package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
	"github.com/devlancehq/vossken_server/store/storetest"
)

// device ls / rm: IDs and days only, never names; revoke ends
// the device's sessions; bad IDs are refused before the store is opened.
func TestDevicesCommands(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	env := []string{"VOSSKEN_ORIGIN=" + origin, "VOSSKEN_DATA_DIR=" + dir}
	ctx := context.Background()
	const (
		vault = "a0000000000000000000000000000000"
		devA  = "d000000000000000000000000000000a"
		devB  = "d000000000000000000000000000000b"
	)
	st, err := sqlite.Open(ctx, filepath.Join(dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tok := sha256.Sum256([]byte("invite"))
	if err := st.CreateInvite(ctx, store.Invite{ID: "inv000000001", TokenHash: tok, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateVault(ctx, store.NewVault{ID: vault, Header: storetest.Header(vault, 1), HeaderRev: 1, PublicKey: "pk"}, tok, now); err != nil {
		t.Fatal(err)
	}
	var access store.Session
	for i, dev := range []string{devA, devB} {
		a := store.Session{TokenHash: sha256.Sum256([]byte{byte(i), 1}), VaultID: vault, Kind: store.KindAccess, Family: sha256.Sum256([]byte{byte(i)}), ExpiresAt: now.Add(time.Hour), DeviceID: dev}
		r := a
		r.TokenHash, r.Kind = sha256.Sum256([]byte{byte(i), 2}), store.KindRefresh
		if err := st.LoginSessions(ctx, now, a, r); err != nil {
			t.Fatal(err)
		}
		access = a
	}
	_ = st.Close()

	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"server", "device", "ls", vault}, env, &out, &errOut); code != 0 {
		t.Fatalf("list: %s", errOut.String())
	}
	if !strings.Contains(out.String(), devA) || !strings.Contains(out.String(), devB) || strings.Contains(out.String(), "signed out") {
		t.Fatalf("list:\n%s", out.String())
	}
	out.Reset()
	if code := run(ctx, []string{"server", "device", "rm", vault, devB}, env, &out, &errOut); code != 0 {
		t.Fatalf("revoke: %s", errOut.String())
	}
	out.Reset()
	_ = run(ctx, []string{"server", "device", "ls", vault}, env, &out, &errOut)
	if strings.Count(out.String(), "signed out") != 1 || !strings.Contains(out.String(), devB+"  ") {
		t.Fatalf("list after revoke:\n%s", out.String())
	}
	st, err = sqlite.Open(ctx, filepath.Join(dir, DBFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Session(ctx, access.TokenHash, now); err == nil {
		t.Fatal("revoked device's session survived")
	}
	_ = st.Close()

	for name, args := range map[string][]string{
		"no sub":         {"devices"},
		"unknown sub":    {"server", "device", "nope", vault},
		"list no id":     {"server", "device", "ls"},
		"revoke one id":  {"server", "device", "rm", vault},
		"bad vault id":   {"server", "device", "ls", "VAULT"},
		"bad device id":  {"server", "device", "rm", vault, "x"},
		"unknown vault":  {"server", "device", "ls", "b0000000000000000000000000000000"},
		"unknown device": {"server", "device", "rm", vault, "d00000000000000000000000000000ff"},
	} {
		errOut.Reset()
		if code := run(ctx, args, env, &out, &errOut); code != 1 {
			t.Errorf("%s: code %d", name, code)
		}
		if strings.Contains(errOut.String(), vault) || strings.Contains(errOut.String(), "d00000000000000000000000000000ff") {
			t.Errorf("%s: an ID in the error: %s", name, errOut.String())
		}
	}
}
