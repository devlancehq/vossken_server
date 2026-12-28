package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

const origin = "https://vault.example.de:8443"

func dataDir(t *testing.T) string {
	d := filepath.Join(t.TempDir(), "data")
	if err := PrepareDataDir(d); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestSelfSignedKeyIsReused(t *testing.T) {
	d := dataDir(t)
	now := time.Now()
	c1, pin1, err := Load(d, "", "", origin, now)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(d, KeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file: %v %v", fi.Mode(), err)
	}
	c2, pin2, err := Load(d, "", "", origin, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if pin1 != pin2 {
		t.Fatal("pin changed across restarts")
	}
	if p, err := Pin(d, "", ""); err != nil || p != pin1 {
		t.Fatalf("Pin: %s %v", p, err)
	}
	if _, err := protocol.ParsePin(pin1); err != nil {
		t.Fatal(err)
	}
	if c1.Leaf.DNSNames[0] != "vault.example.de" || !c2.Leaf.NotAfter.After(now.Add(5*365*24*time.Hour)) {
		t.Fatalf("cert %v %v", c1.Leaf.DNSNames, c2.Leaf.NotAfter)
	}
	ipc, _, err := Load(d, "", "", "https://127.0.0.1:8443", now)
	if err != nil || len(ipc.Leaf.IPAddresses) != 1 {
		t.Fatalf("ip SAN: %v", err)
	}
}

func TestRefusesOpenFiles(t *testing.T) {
	d := dataDir(t)
	if _, _, err := Load(d, "", "", origin, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(d, KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Load(d, "", "", origin, time.Now()); err == nil {
		t.Fatal("world-readable key accepted")
	}
	open := filepath.Join(t.TempDir(), "open")
	if err := os.Mkdir(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := PrepareDataDir(open); err == nil {
		t.Fatal("0755 data dir accepted")
	}
}

func TestOwnCertificate(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "x"},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"vault.example.de"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	kder, _ := x509.MarshalECPrivateKey(key)
	certFile, keyFile := filepath.Join(dir, "c.pem"), filepath.Join(dir, "k.pem")
	_ = os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	_ = os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600)
	_, pin, err := Load(dir, certFile, keyFile, origin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if pin != protocol.PinFromSPKI(spki) {
		t.Fatal("pin is not the SPKI pin of the own key")
	}
	if _, _, err := Load(dir, certFile, "", origin, time.Now()); err == nil {
		t.Fatal("cert without key accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFile)); !os.IsNotExist(err) {
		t.Fatal("self-signed key created although an own certificate was given")
	}
}

func TestSecret(t *testing.T) {
	d := dataDir(t)
	s1, err := LoadOrCreateSecret(d)
	if err != nil || len(s1) != SecretSize {
		t.Fatal(err)
	}
	s2, err := LoadOrCreateSecret(d)
	if err != nil || !bytes.Equal(s1, s2) {
		t.Fatal("secret not stable")
	}
	p := filepath.Join(d, SecretFile)
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	_ = os.WriteFile(p, []byte("short"), 0o600)
	if _, err := LoadOrCreateSecret(d); err == nil {
		t.Fatal("short secret accepted")
	}
}

func TestServerConfig(t *testing.T) {
	c := ServerConfig(tlsCertForTest(t))
	if c.MinVersion < tls.VersionTLS12 || len(c.CipherSuites) == 0 {
		t.Fatal("weak TLS config")
	}
}

func tlsCertForTest(t *testing.T) tls.Certificate {
	c, _, err := Load(dataDir(t), "", "", origin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return c
}
