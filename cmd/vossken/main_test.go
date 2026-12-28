package main

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

const origin = "https://127.0.0.1:8443"

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// start runs `server start` until the returned stop is called; it returns stdout and stderr.
func start(t *testing.T, env []string) (stop func(), stdout, stderr *syncBuf) {
	t.Helper()
	stdout, stderr = &syncBuf{}, &syncBuf{}
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	done := make(chan error, 1)
	go func() { done <- cmdServe(ctx, nil, env, stdout, stderr, ready) }()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		t.Fatalf("serve: %v\n%s", err, stderr)
	case <-time.After(10 * time.Second):
		cancel()
		t.Fatal("serve did not start")
	}
	return func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve stop: %v", err)
		}
	}, stdout, stderr
}

var (
	pinRE    = regexp.MustCompile(`pin: (sha256/[A-Za-z0-9+/=]+)`)
	inviteRE = regexp.MustCompile(`vossken://server\?[^\s]*invite=([A-Za-z0-9_-]+)`)
)

func TestServeLifecycle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	addr := freePort(t)
	env := []string{"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir, "VOSSKEN_LISTEN=" + addr, "VOSSKEN_INVITE_TTL=30d"}

	stop, out, errOut := start(t, env)
	pin := pinRE.FindStringSubmatch(out.String())
	inv := inviteRE.FindStringSubmatch(out.String())
	if pin == nil || inv == nil || !strings.Contains(out.String(), "▀") {
		t.Fatalf("first start output lacks pin / invite / QR:\n%s", out)
	}
	// The first invite is valid 24 h, whatever VOSSKEN_INVITE_TTL says.
	until := regexp.MustCompile(`valid until (\S+)\)`).FindStringSubmatch(out.String())
	if until == nil {
		t.Fatal("no expiry in the first-start output")
	}
	exp, err := time.Parse(time.RFC3339, until[1])
	if err != nil || exp.Before(time.Now().Add(23*time.Hour)) || exp.After(time.Now().Add(24*time.Hour+time.Minute)) {
		t.Fatalf("first invite expires %s", until[1])
	}
	link := inviteRE.FindString(out.String())
	f, err := protocol.ParseSetupLink(link)
	if err != nil || f.Origin != origin || f.Pin != pin[1] || f.Invite != inv[1] {
		t.Fatalf("setup link %q: %v", link, err)
	}
	// Healthcheck against the running server (pinned TLS).
	if err := cmdHealthcheck(context.Background(), nil, env); err != nil {
		t.Fatalf("healthcheck: %v", err)
	}
	// CLI next to the running server: list shows the invite (never the token).
	var lo bytes.Buffer
	if code := run(context.Background(), []string{"server", "invite", "ls"}, env, &lo, os.Stderr); code != 0 || !strings.Contains(lo.String(), "unused") || strings.Contains(lo.String(), inv[1]) {
		t.Fatalf("invite list (%d):\n%s", code, lo.String())
	}
	stop()
	// Request logs never contain the token.
	if strings.Contains(errOut.String(), inv[1]) {
		t.Fatal("invite token in the request log")
	}
	for _, f := range []string{"vossken.db", "tls-key.pem", "server-secret"} {
		fi, err := os.Stat(filepath.Join(dir, f))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}

	// Restart: same pin, no second first invite (the first is still unused).
	stop, out2, _ := start(t, env)
	if p2 := pinRE.FindStringSubmatch(out2.String()); p2 == nil || p2[1] != pin[1] {
		t.Fatalf("pin changed across restart:\n%s", out2)
	}
	if inviteRE.MatchString(out2.String()) {
		t.Fatal("second start printed another invite")
	}
	stop()

	// pin command.
	var po bytes.Buffer
	if code := run(context.Background(), []string{"server", "pin"}, env, &po, os.Stderr); code != 0 || !strings.Contains(po.String(), pin[1]) {
		t.Fatalf("pin: %s", po.String())
	}
	// healthcheck fails when nothing listens.
	if code := run(context.Background(), []string{"server", "healthcheck"}, env, &po, &bytes.Buffer{}); code == 0 {
		t.Fatal("healthcheck ok without a server")
	}
}

func TestInviteCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	env := []string{"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir, "VOSSKEN_LISTEN=" + freePort(t)}
	ctx := context.Background()
	var out, errOut bytes.Buffer
	// Before the first start there is no key, so no pin for the link.
	if run(ctx, []string{"server", "invite", "create"}, env, &out, &errOut) == 0 {
		t.Fatal("invite create without a key")
	}
	stop, _, _ := start(t, env)
	stop()

	// Plain `invite create`: the 7-day default (only the first-start invite is 24 h).
	out.Reset()
	if code := run(ctx, []string{"server", "invite", "create"}, env, &out, &errOut); code != 0 {
		t.Fatalf("create: %s", errOut.String())
	}
	m := regexp.MustCompile(`valid until (\S+)`).FindStringSubmatch(out.String())
	if m == nil {
		t.Fatal(out.String())
	}
	if exp, err := time.Parse(time.RFC3339, m[1]); err != nil || exp.Before(time.Now().Add(7*24*time.Hour-time.Minute)) || exp.After(time.Now().Add(7*24*time.Hour+time.Minute)) {
		t.Fatalf("default invite expires %s", m[1])
	}
	out.Reset()
	if code := run(ctx, []string{"server", "invite", "create", "--expires", "2d", "--count", "2"}, env, &out, &errOut); code != 0 {
		t.Fatalf("create: %s", errOut.String())
	}
	if n := len(inviteRE.FindAllString(out.String(), -1)); n != 2 {
		t.Fatalf("%d links:\n%s", n, out.String())
	}
	id := regexp.MustCompile(`invite ([0-9a-f]{12}) `).FindStringSubmatch(out.String())
	if id == nil {
		t.Fatal("no id")
	}
	out.Reset()
	if code := run(ctx, []string{"server", "invite", "rm", id[1]}, env, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	if code := run(ctx, []string{"server", "invite", "rm", id[1]}, env, &out, &errOut); code == 0 {
		t.Fatal("revoked twice")
	}
	for _, args := range [][]string{
		{"server", "invite", "create", "--expires", "10m"}, {"server", "invite", "create", "--count", "0"},
		{"server", "invite", "create", "--count", "1", "--count", "2"}, {"server", "invite", "rm"}, {"server", "invite", "nope"},
	} {
		if run(ctx, args, env, &out, &errOut) == 0 {
			t.Errorf("%v accepted", args)
		}
	}
	// Closed sign-up: no invites.
	if run(ctx, []string{"server", "invite", "create"}, append(env, "VOSSKEN_SIGNUP=closed"), &out, &errOut) == 0 {
		t.Fatal("invite with closed sign-up")
	}

	// backup
	dst := filepath.Join(t.TempDir(), "backup.db")
	if code := run(ctx, []string{"server", "backup", dst}, env, &out, &errOut); code != 0 {
		t.Fatal(errOut.String())
	}
	if fi, err := os.Stat(dst); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal("backup file", err)
	}
	if run(ctx, []string{"server", "backup", dst}, env, &out, &errOut) == 0 {
		t.Fatal("backup overwrote a file")
	}
}

func TestRefusesToStart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	for name, env := range map[string][]string{
		"no origin":    {"VOSSKEN_DATA_DIR=" + dir},
		"open policy":  {"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir, "VOSSKEN_SIGNUP=open"},
		"typo in env":  {"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir, "VOSSKEN_SIGNUPP=closed"},
		"http origin":  {"VOSSKEN_ORIGIN=http://127.0.0.1:8443", "VOSSKEN_DATA_DIR=" + dir},
		"cert, no key": {"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir, "VOSSKEN_TLS_CERT=/nope"},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), []string{"server", "start"}, env, &out, &errOut); code != 1 || errOut.Len() == 0 {
			t.Errorf("%s: code %d", name, code)
		}
	}
	var out, errOut bytes.Buffer
	if run(context.Background(), []string{"nope"}, nil, &out, &errOut) != 1 {
		t.Fatal("unknown command")
	}
	out.Reset()
	if run(context.Background(), []string{"version"}, nil, &out, &errOut) != 0 || !strings.Contains(out.String(), fmt.Sprintf("API %d", protocol.APIVersion)) {
		t.Fatal(out.String())
	}
}

func TestCommandLayout(t *testing.T) {
	for _, c := range []struct {
		args []string
		code int
		want string
	}{
		{nil, 0, "vossken server"},
		{[]string{"help"}, 0, "vossken server"},
		{[]string{"server"}, 0, "invite create"},
		{[]string{"server", "help"}, 0, "VOSSKEN_ORIGIN"},
		{[]string{"server", "nope"}, 1, ""},
		{[]string{"serve"}, 1, ""},
		{[]string{"invite", "create"}, 1, ""},
	} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), c.args, nil, &out, &errOut); code != c.code || !strings.Contains(out.String(), c.want) {
			t.Errorf("%v: code %d\n%s", c.args, code, out.String())
		}
	}
	// list / remove are aliases of ls / rm.
	dir := filepath.Join(t.TempDir(), "data")
	env := []string{"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir}
	for _, args := range [][]string{{"server", "invite", "list"}, {"server", "invite", "ls"}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, env, &out, &errOut); code != 0 || !strings.Contains(out.String(), "STATUS") {
			t.Errorf("%v: %s", args, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"server", "invite", "remove", "nope"}, env, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "invite rm") {
		t.Errorf("invite remove: %s", errOut.String())
	}
}

func TestQRRender(t *testing.T) {
	// 3×3 with the centre black: 2 quiet rows above → all blocks on the first line.
	s := renderQR(3, func(x, y int) bool { return x == 1 && y == 1 })
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != 4 || lines[0] != strings.Repeat("█", 7) {
		t.Fatalf("%q", lines)
	}
	if !strings.Contains(lines[1], "▄") && !strings.Contains(lines[1], "▀") {
		t.Fatalf("centre module missing: %q", lines[1])
	}
	var b bytes.Buffer
	printQR(&b, strings.Repeat("x", 5000)) // too long: prints nothing, no panic
	if b.Len() != 0 {
		t.Fatal("printed an oversized QR")
	}
}
