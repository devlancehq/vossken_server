// Package tlsutil handles the server's TLS key and its pin, and the server secret for fake
// prelogin answers.
//
// The app pins the SHA-256 of the leaf certificate's public key (SPKI). What matters for a
// stable pin is the KEY, not the certificate:
//   - No cert / key given → one ECDSA P-256 key is created ONCE in the data dir
//     (tls-key.pem, 0600) and reused on every start. The self-signed certificate around it
//     is made fresh in memory at each start, so it never needs renewing and the pin never
//     changes. The app accepts a self-signed certificate only because the pin matches.
//   - Cert + key files given (e.g. Let's Encrypt) → used as they are; the operator must
//     reuse the key on renewal, otherwise the pin changes and every device stops syncing.
//     New files are read at the next start.
package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

// File names inside the data dir.
const (
	KeyFile    = "tls-key.pem"
	SecretFile = "server-secret"
	SecretSize = 32
)

// certLifetime: the in-memory self-signed certificate. Devices check only the pin, so the
// dates are cosmetic; long enough that a running server never serves an expired one.
const certLifetime = 10 * 365 * 24 * time.Hour

// Load returns the server certificate and its pin. certFile and keyFile are both set (own
// certificate) or both empty (self-signed key in dataDir, created once). origin names the
// host in the self-signed certificate.
func Load(dataDir, certFile, keyFile, origin string, now time.Time) (tls.Certificate, string, error) {
	switch {
	case certFile != "" && keyFile != "":
		c, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("tls: load certificate: %w", err)
		}
		if c.Leaf == nil {
			if c.Leaf, err = x509.ParseCertificate(c.Certificate[0]); err != nil {
				return tls.Certificate{}, "", fmt.Errorf("tls: parse certificate: %w", err)
			}
		}
		return c, protocol.PinFromSPKI(c.Leaf.RawSubjectPublicKeyInfo), nil
	case certFile != "" || keyFile != "":
		return tls.Certificate{}, "", errors.New("tls: give both the certificate and the key file, or neither")
	}
	key, err := loadOrCreateKey(filepath.Join(dataDir, KeyFile))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	c, err := selfSigned(key, origin, now)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	return c, protocol.PinFromSPKI(c.Leaf.RawSubjectPublicKeyInfo), nil
}

// Pin returns the pin of the key in dataDir (or of the given certificate) without creating
// anything: `vossken server pin` and the healthcheck use it.
func Pin(dataDir, certFile, keyFile string) (string, error) {
	if certFile != "" || keyFile != "" {
		c, _, err := Load(dataDir, certFile, keyFile, "", time.Now())
		if err != nil {
			return "", err
		}
		return protocol.PinFromSPKI(c.Leaf.RawSubjectPublicKeyInfo), nil
	}
	key, err := readKey(filepath.Join(dataDir, KeyFile))
	if err != nil {
		return "", err
	}
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", err
	}
	return protocol.PinFromSPKI(spki), nil
}

// ServerConfig is the TLS configuration: TLS 1.2 minimum (1.3 preferred by Go), only AEAD
// cipher suites with forward secrecy for 1.2.
func ServerConfig(c tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{c},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
		},
	}
}

func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	k, err := readKey(path)
	if err == nil {
		return k, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("tls: generate key: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := writeNew(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		return nil, fmt.Errorf("tls: write key: %w", err)
	}
	return k, nil
}

func readKey(path string) (*ecdsa.PrivateKey, error) {
	b, err := readPrivate(path)
	if err != nil {
		return nil, err
	}
	blk, rest := pem.Decode(b)
	if blk == nil || blk.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("tls: the key file is not a PKCS#8 PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("tls: parse key: %w", err)
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || ek.Curve != elliptic.P256() {
		return nil, errors.New("tls: the key file must hold an ECDSA P-256 key")
	}
	return ek, nil
}

// readPrivate reads a file that must be private to the server's user: a key or secret file
// that others can read is refused (fail closed) instead of being used or "fixed".
func readPrivate(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must be a regular file with mode 0600", filepath.Base(path))
	}
	return os.ReadFile(path)
}

// writeNew creates path with mode 0600; it never overwrites. Written to a temp file,
// synced, then linked into place.
func writeNew(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // after the link: only the temp name goes
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Link(tmp.Name(), path) // fails if path exists
}

func selfSigned(key *ecdsa.PrivateKey, origin string, now time.Time) (tls.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Vossken server"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(certLifetime),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if u, err := url.Parse(origin); err == nil && u.Hostname() != "" {
		if ip := net.ParseIP(u.Hostname()); ip != nil {
			tmpl.IPAddresses = []net.IP{ip}
		} else {
			tmpl.DNSNames = []string{u.Hostname()}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("tls: create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, nil
}

// LoadOrCreateSecret returns the server secret (32 random bytes in dataDir/server-secret,
// 0600, created once). It keys the fake prelogin answers for unknown vaults, so they stay
// the same across restarts.
func LoadOrCreateSecret(dataDir string) ([]byte, error) {
	path := filepath.Join(dataDir, SecretFile)
	b, err := readPrivate(path)
	if err == nil {
		if len(b) != SecretSize {
			return nil, errors.New("server-secret has the wrong size")
		}
		return b, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	b = make([]byte, SecretSize)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	if err := writeNew(path, b); err != nil {
		return nil, fmt.Errorf("write server secret: %w", err)
	}
	return b, nil
}

// PrepareDataDir creates dataDir with mode 0700 if needed and refuses a directory others
// can read or write (it holds the key, the secret and the database).
func PrepareDataDir(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	fi, err := os.Stat(dataDir)
	if err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	if !fi.IsDir() || fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("data dir %s must be a directory with mode 0700", dataDir)
	}
	return nil
}
