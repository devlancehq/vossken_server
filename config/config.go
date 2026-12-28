// Package config reads the server settings from flags and environment variables; there is
// no config file. A flag wins over its env variable. Every value is validated; anything
// unknown or invalid refuses to start (fail closed) — including an unknown VOSSKEN_*
// variable, so a typo never silently falls back to a default.
package config

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/policy"
	"github.com/devlancehq/vossken_server/store"
)

// Config is the server configuration.
type Config struct {
	Origin  string // required for server start and invite create
	Listen  string
	DataDir string
	TLSCert string
	TLSKey  string
	SignUp  policy.SignUp

	Limits       store.Limits
	MaxBodyBytes int64 // push request body
	MaxPullBytes int64 // row bytes per pull page (decoded; base64 adds a third)

	AccessTTL  time.Duration
	RefreshTTL time.Duration
	InviteTTL  time.Duration

	RatePerIP    int // failed attempts per minute per IP address
	RatePerVault int // failed logins and signed actions per minute per vault
}

type setting struct {
	flag, env, def, help string
	set                  func(c *Config, v string) error
}

var settings = []setting{
	{"origin", "VOSSKEN_ORIGIN", "", "public origin, e.g. https://vault.example.de:8443 (required)", setOrigin},
	{"listen", "VOSSKEN_LISTEN", ":8443", "address to listen on", setListen},
	{"data-dir", "VOSSKEN_DATA_DIR", "/data", "directory for the database, TLS key and server secret", setDataDir},
	{"tls-cert", "VOSSKEN_TLS_CERT", "", "certificate file (PEM); empty = self-signed key in the data dir", func(c *Config, v string) error { c.TLSCert = v; return nil }},
	{"tls-key", "VOSSKEN_TLS_KEY", "", "key file (PEM) for -tls-cert", func(c *Config, v string) error { c.TLSKey = v; return nil }},
	{"signup", "VOSSKEN_SIGNUP", "invite", "sign-up policy: invite or closed", setSignUp},
	{"max-records", "VOSSKEN_MAX_RECORDS", "50000", "records per vault incl. deleted ones", intSetter(func(c *Config) *int64 { return &c.Limits.MaxRecords }, 1, 10_000_000)},
	{"max-record-bytes", "VOSSKEN_MAX_RECORD_BYTES", "256KiB", "bytes per record", sizeSetter(func(c *Config) *int64 { return &c.Limits.MaxRecordBytes }, 1<<10, 4<<20)},
	{"max-vault-bytes", "VOSSKEN_MAX_VAULT_BYTES", "100MiB", "bytes per vault", sizeSetter(func(c *Config) *int64 { return &c.Limits.MaxVaultBytes }, 1<<20, 100<<30)},
	{"max-body-bytes", "VOSSKEN_MAX_BODY_BYTES", "8MiB", "bytes per push request", sizeSetter(func(c *Config) *int64 { return &c.MaxBodyBytes }, 1<<20, 64<<20)},
	{"max-pull-bytes", "VOSSKEN_MAX_PULL_BYTES", "8MiB", "record bytes per pull page (below the app's 16 MiB answer limit)", sizeSetter(func(c *Config) *int64 { return &c.MaxPullBytes }, 1<<20, 10<<20)},
	{"access-ttl", "VOSSKEN_ACCESS_TTL", "15m", "access token lifetime", durSetter(func(c *Config) *time.Duration { return &c.AccessTTL }, time.Minute, 24*time.Hour)},
	{"refresh-ttl", "VOSSKEN_REFRESH_TTL", "720h", "refresh token lifetime", durSetter(func(c *Config) *time.Duration { return &c.RefreshTTL }, time.Hour, 365*24*time.Hour)},
	{"invite-ttl", "VOSSKEN_INVITE_TTL", "168h", "default invite lifetime", durSetter(func(c *Config) *time.Duration { return &c.InviteTTL }, time.Hour, 365*24*time.Hour)},
	{"rate-per-ip", "VOSSKEN_RATE_PER_IP", "30", "failed attempts per minute per IP", intSetterInt(func(c *Config) *int { return &c.RatePerIP }, 1, 100_000)},
	{"rate-per-vault", "VOSSKEN_RATE_PER_VAULT", "10", "failed logins and actions per minute per vault", intSetterInt(func(c *Config) *int { return &c.RatePerVault }, 1, 100_000)},
}

// Parse reads args (flags, without the command name) and environ ("KEY=value" pairs,
// os.Environ()). Unknown flags, unknown VOSSKEN_* variables and invalid values are errors.
func Parse(args, environ []string) (Config, error) {
	var c Config
	known := map[string]bool{}
	env := map[string]string{}
	for _, s := range settings {
		known[s.env] = true
	}
	var unknown []string
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "VOSSKEN_") {
			if !known[k] {
				unknown = append(unknown, k)
				continue
			}
			env[k] = v
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return Config{}, fmt.Errorf("unknown setting %s", strings.Join(unknown, ", "))
	}

	fs := flag.NewFlagSet("vossken server", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	vals := make([]*string, len(settings))
	for i, s := range settings {
		vals[i] = fs.String(s.flag, "", s.help)
	}
	if err := fs.Parse(args); err != nil {
		return Config{}, fmt.Errorf("flags: %w", err)
	}
	if fs.NArg() > 0 {
		return Config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })

	for i, s := range settings {
		v, from := s.def, "default"
		if ev, ok := env[s.env]; ok {
			v, from = ev, s.env
		}
		if setFlags[s.flag] {
			v, from = *vals[i], "-"+s.flag
		}
		if err := s.set(&c, v); err != nil {
			return Config{}, fmt.Errorf("%s: %w", from, err)
		}
	}
	if c.RefreshTTL <= c.AccessTTL {
		return Config{}, errors.New("refresh-ttl must be longer than access-ttl")
	}
	if c.Limits.MaxRecordBytes > c.Limits.MaxVaultBytes {
		return Config{}, errors.New("max-record-bytes must not exceed max-vault-bytes")
	}
	if c.Limits.MaxRecordBytes > c.MaxBodyBytes || c.Limits.MaxRecordBytes > c.MaxPullBytes {
		return Config{}, errors.New("max-record-bytes must fit into max-body-bytes and max-pull-bytes")
	}
	return c, nil
}

// RequireOrigin is checked by the commands that need the public origin.
func (c Config) RequireOrigin() error {
	if c.Origin == "" {
		return errors.New("VOSSKEN_ORIGIN (or -origin) is required, e.g. https://vault.example.de:8443")
	}
	return nil
}

// Usage lists every setting (for --help).
func Usage() string {
	var b strings.Builder
	for _, s := range settings {
		def := s.def
		if def == "" {
			def = "(none)"
		}
		fmt.Fprintf(&b, "  -%-18s %-26s %s (default %s)\n", s.flag, s.env, s.help, def)
	}
	return b.String()
}

func setOrigin(c *Config, v string) error {
	if v == "" {
		return nil // checked by RequireOrigin where needed
	}
	if !protocol.ValidOrigin(v) {
		n, err := protocol.NormalizeOrigin(v)
		if err != nil {
			return fmt.Errorf("origin must be https://host[:port] (lowercase, no path)")
		}
		return fmt.Errorf("origin must be written exactly as %s", n)
	}
	c.Origin = v
	return nil
}

func setListen(c *Config, v string) error {
	host, port, err := net.SplitHostPort(v)
	if err != nil {
		return errors.New("listen must be host:port or :port")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return errors.New("listen port must be 1-65535")
	}
	if host != "" && net.ParseIP(host) == nil && host != "localhost" {
		return errors.New("listen host must be an IP address or empty")
	}
	c.Listen = v
	return nil
}

func setDataDir(c *Config, v string) error {
	if v == "" || strings.ContainsAny(v, "?#\x00") {
		return errors.New("data-dir must be a plain directory path")
	}
	c.DataDir = v
	return nil
}

func setSignUp(c *Config, v string) error {
	p, err := policy.ParseSignUp(v)
	if err != nil {
		return err
	}
	c.SignUp = p
	return nil
}

func intSetter(field func(*Config) *int64, minV, maxV int64) func(*Config, string) error {
	return func(c *Config, v string) error {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < minV || n > maxV {
			return fmt.Errorf("must be a whole number from %d to %d", minV, maxV)
		}
		*field(c) = n
		return nil
	}
}

func intSetterInt(field func(*Config) *int, minV, maxV int) func(*Config, string) error {
	return func(c *Config, v string) error {
		n, err := strconv.Atoi(v)
		if err != nil || n < minV || n > maxV {
			return fmt.Errorf("must be a whole number from %d to %d", minV, maxV)
		}
		*field(c) = n
		return nil
	}
}

// ParseSize reads "1024", "256KiB", "100MiB" or "1GiB" (binary units only).
func ParseSize(v string) (int64, error) {
	mult := int64(1)
	for _, u := range []struct {
		s string
		m int64
	}{{"KiB", 1 << 10}, {"MiB", 1 << 20}, {"GiB", 1 << 30}} {
		if rest, ok := strings.CutSuffix(v, u.s); ok {
			v, mult = rest, u.m
			break
		}
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 || n > (1<<62)/mult {
		return 0, errors.New("invalid size")
	}
	return n * mult, nil
}

func sizeSetter(field func(*Config) *int64, minV, maxV int64) func(*Config, string) error {
	return func(c *Config, v string) error {
		n, err := ParseSize(v)
		if err != nil || n < minV || n > maxV {
			return fmt.Errorf("must be a size from %d to %d bytes (e.g. 256KiB, 100MiB)", minV, maxV)
		}
		*field(c) = n
		return nil
	}
}

// ParseDuration reads a Go duration ("15m", "720h") or whole days ("7d").
func ParseDuration(v string) (time.Duration, error) {
	if d, ok := strings.CutSuffix(v, "d"); ok {
		n, err := strconv.Atoi(d)
		if err != nil || n < 0 || n > 3650 {
			return 0, errors.New("invalid duration")
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	return time.ParseDuration(v)
}

func durSetter(field func(*Config) *time.Duration, minV, maxV time.Duration) func(*Config, string) error {
	return func(c *Config, v string) error {
		d, err := ParseDuration(v)
		if err != nil || d < minV || d > maxV {
			return fmt.Errorf("must be a duration from %s to %s (e.g. 15m, 720h, 7d)", minV, maxV)
		}
		*field(c) = d
		return nil
	}
}
