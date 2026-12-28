package config

import (
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_server/policy"
)

const origin = "https://vault.example.de:8443"

func TestDefaults(t *testing.T) {
	c, err := Parse(nil, []string{"VOSSKEN_ORIGIN=" + origin, "PATH=/bin", "HOME=/x"})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.RequireOrigin(); err != nil {
		t.Fatal(err)
	}
	if c.Origin != origin || c.Listen != ":8443" || c.DataDir != "/data" || c.SignUp != policy.SignUpInvite ||
		c.Limits.MaxRecords != 50000 || c.Limits.MaxRecordBytes != 256<<10 || c.Limits.MaxVaultBytes != 100<<20 ||
		c.MaxBodyBytes != 8<<20 || c.MaxPullBytes != 8<<20 || c.AccessTTL != 15*time.Minute ||
		c.RefreshTTL != 720*time.Hour || c.InviteTTL != 7*24*time.Hour || c.RatePerIP != 30 || c.RatePerVault != 10 {
		t.Fatalf("defaults %+v", c)
	}
}

func TestFlagWinsOverEnv(t *testing.T) {
	c, err := Parse([]string{"-listen", "127.0.0.1:9443", "--signup=closed"}, []string{"VOSSKEN_LISTEN=:1", "VOSSKEN_ORIGIN=" + origin})
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:9443" || c.SignUp != policy.SignUpClosed {
		t.Fatalf("%+v", c)
	}
}

func TestRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		args, env []string
	}{
		"open policy":      {env: []string{"VOSSKEN_SIGNUP=open"}},
		"unknown policy":   {args: []string{"-signup", "whatever"}},
		"unknown env":      {env: []string{"VOSSKEN_ORIGN=" + origin}},
		"unknown flag":     {args: []string{"-foo", "1"}},
		"positional":       {args: []string{"extra"}},
		"http origin":      {env: []string{"VOSSKEN_ORIGIN=http://vault.example.de"}},
		"origin path":      {env: []string{"VOSSKEN_ORIGIN=https://vault.example.de/x"}},
		"origin uppercase": {env: []string{"VOSSKEN_ORIGIN=https://Vault.example.de"}},
		"origin port 443":  {env: []string{"VOSSKEN_ORIGIN=https://vault.example.de:443"}},
		"bad listen":       {env: []string{"VOSSKEN_LISTEN=8443"}},
		"bad port":         {env: []string{"VOSSKEN_LISTEN=:0"}},
		"listen hostname":  {env: []string{"VOSSKEN_LISTEN=example.de:8443"}},
		"empty data dir":   {env: []string{"VOSSKEN_DATA_DIR="}},
		"zero records":     {env: []string{"VOSSKEN_MAX_RECORDS=0"}},
		"bad size":         {env: []string{"VOSSKEN_MAX_VAULT_BYTES=100MB"}},
		"negative ttl":     {env: []string{"VOSSKEN_ACCESS_TTL=-1m"}},
		"refresh<=access":  {env: []string{"VOSSKEN_ACCESS_TTL=2h", "VOSSKEN_REFRESH_TTL=1h"}},
		"record>vault":     {env: []string{"VOSSKEN_MAX_RECORD_BYTES=4MiB", "VOSSKEN_MAX_VAULT_BYTES=1MiB"}},
		"record>body":      {env: []string{"VOSSKEN_MAX_RECORD_BYTES=4MiB", "VOSSKEN_MAX_BODY_BYTES=2MiB"}},
		"rate zero":        {env: []string{"VOSSKEN_RATE_PER_IP=0"}},
	} {
		if _, err := Parse(tc.args, tc.env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOriginRequired(t *testing.T) {
	c, err := Parse(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.RequireOrigin() == nil {
		t.Fatal("no origin accepted")
	}
}

func TestParsers(t *testing.T) {
	for in, want := range map[string]int64{"0": 0, "1024": 1024, "256KiB": 256 << 10, "100MiB": 100 << 20, "1GiB": 1 << 30} {
		if got, err := ParseSize(in); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "1KB", "-1", "1.5MiB", "MiB", "99999999999GiB"} {
		if _, err := ParseSize(in); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
	if d, err := ParseDuration("7d"); err != nil || d != 7*24*time.Hour {
		t.Fatal(d, err)
	}
	if _, err := ParseDuration("xd"); err == nil {
		t.Fatal("xd accepted")
	}
	if !strings.Contains(Usage(), "VOSSKEN_ORIGIN") {
		t.Fatal("usage")
	}
}
