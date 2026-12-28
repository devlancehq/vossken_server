// Package storetest is the conformance suite for store.Store. Every backend
// runs it from its own tests:
//
//	func TestConformance(t *testing.T) { storetest.Run(t, func(t *testing.T) store.Store { … }) }
//
// It checks the rules a backend must keep inside its transactions: byte-exact vv and
// modifiedAt, all-or-nothing push, seq order, quotas, conflicts, invites used once even
// under concurrency, refresh-token reuse detection, header rev = current + 1, and that
// deleting a vault leaves nothing behind.
package storetest

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/store"
)

// Factory returns a new, empty store; the suite closes it.
type Factory func(t *testing.T) store.Store

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

const (
	vaultA = "a0000000000000000000000000000000"
	vaultB = "b0000000000000000000000000000000"
	vaultC = "c0000000000000000000000000000000"
	devA   = "d000000000000000000000000000000a"
	devB   = "d000000000000000000000000000000b"
)

// Run runs every conformance test against stores from newStore.
func Run(t *testing.T, newStore Factory) {
	tests := map[string]func(*testing.T, store.Store){
		"CreateVaultConsumesInvite":   testCreateVaultConsumesInvite,
		"InviteRules":                 testInviteRules,
		"InviteOnceUnderConcurrency":  testInviteOnceUnderConcurrency,
		"ChangeHeaderRev":             testChangeHeaderRev,
		"Nonces":                      testNonces,
		"SessionsAndRefreshRotation":  testSessions,
		"RefreshReuseEndsAllSessions": testRefreshReuse,
		"PushPullByteExact":           testPushPullByteExact,
		"PushRules":                   testPushRules,
		"PushAllOrNothing":            testPushAllOrNothing,
		"Quotas":                      testQuotas,
		"PullPaging":                  testPullPaging,
		"DeleteVaultRemovesAll":       testDeleteVault,
		"DeleteExpired":               testDeleteExpired,
		"DeviceLoginRules":            testDeviceLogin,
		"DeviceRefreshRules":          testDeviceRefresh,
		"RevokeDevice":                testRevokeDevice,
	}
	for name, fn := range tests {
		t.Run(name, func(t *testing.T) {
			s := newStore(t)
			t.Cleanup(func() { _ = s.Close() })
			fn(t, s)
		})
	}
}

// ---------------------------------------------------------------------------
// Helpers

func hash(s string) store.Hash { return sha256.Sum256([]byte(s)) }

// Header returns a valid canonical header of vaultID at rev (exported for other tests).
func Header(vaultID string, rev uint64) string {
	return protocol.EncodeHeader(protocol.Header{
		HeaderRev:         rev,
		KDF:               protocol.DefaultKDF(),
		Salt:              protocol.EncodeBase64(make([]byte, 16)),
		VaultID:           vaultID,
		WrappedAccountKey: protocol.EncodeBase64(make([]byte, protocol.WrappedAccountKeySize)),
	})
}

func mustInvite(t *testing.T, s store.Store, id, token string, expires time.Time) {
	t.Helper()
	if err := s.CreateInvite(context.Background(), store.Invite{ID: id, TokenHash: hash(token), CreatedAt: t0, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
}

var inviteCounter atomic.Int64

func mustVault(t *testing.T, s store.Store, id string) {
	t.Helper()
	n := inviteCounter.Add(1)
	tok := fmt.Sprintf("invite-%d-for-%s", n, id)
	mustInvite(t, s, fmt.Sprintf("inv-%d", n), tok, t0.Add(time.Hour))
	if err := s.CreateVault(context.Background(), store.NewVault{ID: id, Header: Header(id, 1), HeaderRev: 1, PublicKey: "pk1"}, hash(tok), t0); err != nil {
		t.Fatal(err)
	}
}

// Rec builds a valid record (exported for other tests). vv is a canonical vector string.
func Rec(id, vv string, blobLen int) protocol.Record {
	blob := make([]byte, blobLen)
	for i := range blob {
		blob[i] = byte((i + len(id)) & 0xff)
	}
	return protocol.Record{
		Blob:       protocol.EncodeBase64(blob),
		ID:         id,
		ModifiedAt: "2026-12-17T10:00:00.123456789Z",
		ModifiedBy: devA,
		VV:         vv,
		WrappedKey: protocol.EncodeBase64(make([]byte, protocol.WrappedKeySize)),
	}
}

func vv(pairs ...any) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q:%d", pairs[i], pairs[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

func recID(n int) string { return fmt.Sprintf("%032x", n) }

func push(t *testing.T, s store.Store, vault string, l store.Limits, recs ...protocol.Record) (store.PushResult, error) {
	t.Helper()
	sizes := make([]int, len(recs))
	for i, r := range recs {
		n, err := r.Validate()
		if err != nil {
			t.Fatalf("test record invalid: %v", err)
		}
		sizes[i] = n
	}
	return s.Push(context.Background(), vault, recs, sizes, l)
}

func mustPush(t *testing.T, s store.Store, vault string, recs ...protocol.Record) store.PushResult {
	t.Helper()
	r, err := push(t, s, vault, store.Limits{}, recs...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func pullAll(t *testing.T, s store.Store, vault string) []protocol.Record {
	t.Helper()
	rows, _, more, err := s.Pull(context.Background(), vault, 0, 100000, 1<<40)
	if err != nil || more {
		t.Fatalf("pull: %v, more=%v", err, more)
	}
	return rows
}

// ---------------------------------------------------------------------------
// Vaults and invites

func testCreateVaultConsumesInvite(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustInvite(t, s, "inv1", "tok1", t0.Add(time.Hour))
	nv := store.NewVault{ID: vaultA, Header: Header(vaultA, 1), HeaderRev: 1, PublicKey: "pk"}
	if err := s.CreateVault(ctx, nv, hash("tok1"), t0); err != nil {
		t.Fatal(err)
	}
	v, err := s.Vault(ctx, vaultA)
	if err != nil || v.Header != nv.Header || v.HeaderRev != 1 || v.PublicKey != "pk" || v.Seq != 0 || v.RecordCount != 0 {
		t.Fatalf("vault = %+v, %v", v, err)
	}
	if n, _ := s.CountVaults(ctx); n != 1 {
		t.Fatalf("CountVaults = %d", n)
	}
	// The used invite can't be used again.
	if err := s.CreateVault(ctx, store.NewVault{ID: vaultB, Header: Header(vaultB, 1), HeaderRev: 1, PublicKey: "pk"}, hash("tok1"), t0); !errors.Is(err, store.ErrInviteInvalid) {
		t.Fatalf("reused invite: %v", err)
	}
	// Existing vault ID: ErrVaultExists, and the new invite stays unused.
	mustInvite(t, s, "inv2", "tok2", t0.Add(time.Hour))
	if err := s.CreateVault(ctx, nv, hash("tok2"), t0); !errors.Is(err, store.ErrVaultExists) {
		t.Fatalf("existing vault: %v", err)
	}
	if n, _ := s.CountUsableInvites(ctx, t0); n != 1 {
		t.Fatalf("invite consumed by a failed register: %d usable", n)
	}
	// Without a valid invite an existing vault is not revealed.
	if err := s.CreateVault(ctx, nv, hash("nope"), t0); !errors.Is(err, store.ErrInviteInvalid) {
		t.Fatalf("no invite + existing vault: %v", err)
	}
	if _, err := s.Vault(ctx, vaultB); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown vault: %v", err)
	}
}

func testInviteRules(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustInvite(t, s, "old", "tok-old", t0.Add(time.Minute))
	mustInvite(t, s, "rev", "tok-rev", t0.Add(time.Hour))
	nv := store.NewVault{ID: vaultA, Header: Header(vaultA, 1), HeaderRev: 1, PublicKey: "pk"}
	if err := s.CreateVault(ctx, nv, hash("tok-old"), t0.Add(time.Minute)); !errors.Is(err, store.ErrInviteInvalid) {
		t.Fatalf("expired invite (at expiry): %v", err)
	}
	if err := s.RevokeInvite(ctx, "rev"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateVault(ctx, nv, hash("tok-rev"), t0); !errors.Is(err, store.ErrInviteInvalid) {
		t.Fatalf("revoked invite: %v", err)
	}
	if err := s.RevokeInvite(ctx, "rev"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoke twice: %v", err)
	}
	mustInvite(t, s, "ok", "tok-ok", t0.Add(time.Hour))
	if err := s.CreateVault(ctx, nv, hash("tok-ok"), t0); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeInvite(ctx, "ok"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("revoking a used invite: %v", err)
	}
	invs, err := s.Invites(ctx)
	if err != nil || len(invs) != 2 {
		t.Fatalf("Invites = %+v, %v", invs, err)
	}
	for _, inv := range invs {
		if inv.ID == "ok" && inv.UsedAt.IsZero() {
			t.Fatal("used invite listed as unused")
		}
	}
	if n, _ := s.CountUsableInvites(ctx, t0.Add(time.Minute)); n != 0 {
		t.Fatalf("usable = %d", n)
	}
}

func testInviteOnceUnderConcurrency(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustInvite(t, s, "one", "tok-one", t0.Add(time.Hour))
	const n = 16
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		oks  int
		errs []error
	)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := fmt.Sprintf("%032x", i+1)
			err := s.CreateVault(ctx, store.NewVault{ID: id, Header: Header(id, 1), HeaderRev: 1, PublicKey: "pk"}, hash("tok-one"), t0)
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				oks++
			} else if !errors.Is(err, store.ErrInviteInvalid) {
				errs = append(errs, err)
			}
		}()
	}
	wg.Wait()
	if oks != 1 || len(errs) != 0 {
		t.Fatalf("%d registers succeeded with one invite; other errors: %v", oks, errs)
	}
	if c, _ := s.CountVaults(ctx); c != 1 {
		t.Fatalf("%d vaults", c)
	}
}

func testChangeHeaderRev(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	acc, ref := pair(vaultA, "acc", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, t0, acc, ref); err != nil {
		t.Fatal(err)
	}
	for _, rev := range []uint64{0, 1, 3, 10} {
		if err := s.ChangeHeader(ctx, vaultA, Header(vaultA, rev), rev, "pk-x"); !errors.Is(err, store.ErrConflict) {
			t.Fatalf("rev %d over 1: %v", rev, err)
		}
	}
	if _, err := s.Session(ctx, acc.TokenHash, t0); err != nil {
		t.Fatal("refused change ended sessions")
	}
	if err := s.ChangeHeader(ctx, vaultA, Header(vaultA, 2), 2, "pk2"); err != nil {
		t.Fatal(err)
	}
	v, _ := s.Vault(ctx, vaultA)
	if v.HeaderRev != 2 || v.PublicKey != "pk2" || v.Header != Header(vaultA, 2) {
		t.Fatalf("after change: %+v", v)
	}
	if _, err := s.Session(ctx, acc.TokenHash, t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("header change did not end the sessions")
	}
	if err := s.ChangeHeader(ctx, vaultA, Header(vaultA, 2), 2, "pk2"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("same rev again: %v", err)
	}
	if err := s.ChangeHeader(ctx, vaultB, Header(vaultB, 2), 2, "pk"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown vault: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Nonces and sessions

func testNonces(t *testing.T, s store.Store) {
	ctx := context.Background()
	exp := t0.Add(60 * time.Second)
	if ok, err := s.UseNonce(ctx, hash("n1"), exp); !ok || err != nil {
		t.Fatalf("first use: %v %v", ok, err)
	}
	if ok, err := s.UseNonce(ctx, hash("n1"), exp); ok || err != nil {
		t.Fatalf("replay accepted: %v %v", ok, err)
	}
	if ok, _ := s.UseNonce(ctx, hash("n2"), exp); !ok {
		t.Fatal("another nonce refused")
	}
	// Used nonces are kept until they expire, then dropped.
	if err := s.DeleteExpired(ctx, exp.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.UseNonce(ctx, hash("n1"), exp); ok {
		t.Fatal("used nonce dropped before it expired")
	}
	if err := s.DeleteExpired(ctx, exp); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.UseNonce(ctx, hash("n1"), exp); !ok {
		t.Fatal("expired used nonce kept")
	}
}

// pair returns the access + refresh sessions of one login by devA.
func pair(vault, prefix string, exp time.Time) (store.Session, store.Session) {
	return devPair(vault, devA, prefix, exp)
}

func devPair(vault, device, prefix string, exp time.Time) (store.Session, store.Session) {
	return store.Session{TokenHash: hash(prefix + "-a"), VaultID: vault, Kind: store.KindAccess, Family: hash(prefix), ExpiresAt: exp, DeviceID: device},
		store.Session{TokenHash: hash(prefix + "-r"), VaultID: vault, Kind: store.KindRefresh, Family: hash(prefix), ExpiresAt: exp.Add(time.Hour), DeviceID: device}
}

func testSessions(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	a, r := pair(vaultA, "l1", t0.Add(15*time.Minute))
	if err := s.LoginSessions(ctx, t0, a, r); err != nil {
		t.Fatal(err)
	}
	got, err := s.Session(ctx, a.TokenHash, t0)
	if err != nil || got.VaultID != vaultA || got.Kind != store.KindAccess || got.Family != a.Family || got.DeviceID != devA {
		t.Fatalf("Session = %+v, %v", got, err)
	}
	if _, err := s.Session(ctx, a.TokenHash, t0.Add(15*time.Minute)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("expired access token accepted")
	}
	if _, err := s.Session(ctx, hash("unknown"), t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("unknown token accepted")
	}
	// Rotation: access token cannot rotate; refresh can, once.
	na, nr := pair("ignored", "l2", t0.Add(30*time.Minute))
	if err := s.RotateRefresh(ctx, a.TokenHash, t0, na, nr); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("rotating an access token: %v", err)
	}
	if err := s.RotateRefresh(ctx, r.TokenHash, t0, na, nr); err != nil {
		t.Fatal(err)
	}
	got, err = s.Session(ctx, nr.TokenHash, t0)
	if err != nil || got.VaultID != vaultA || got.Family != r.Family {
		t.Fatalf("rotated refresh = %+v, %v (vault / family must come from the old token)", got, err)
	}
	if _, err := s.Session(ctx, r.TokenHash, t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("used refresh token still valid as a session")
	}
	// Expired refresh token.
	xa, xr := pair(vaultA, "l3", t0)
	if err := s.LoginSessions(ctx, t0, xa, xr); err != nil {
		t.Fatal(err)
	}
	ya, yr := pair(vaultA, "l4", t0)
	if err := s.RotateRefresh(ctx, xr.TokenHash, xr.ExpiresAt, ya, yr); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("expired refresh rotated: %v", err)
	}
	// Logout ends exactly one family.
	if err := s.EndFamily(ctx, r.Family); err != nil {
		t.Fatal(err)
	}
	for _, h := range []store.Hash{a.TokenHash, na.TokenHash, nr.TokenHash} {
		if _, err := s.Session(ctx, h, t0); !errors.Is(err, store.ErrUnauthorized) {
			t.Fatal("logout left a session of its family")
		}
	}
	if _, err := s.Session(ctx, xa.TokenHash, t0.Add(-time.Second)); err != nil {
		t.Fatalf("logout ended another family: %v", err)
	}
}

func testRefreshReuse(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	mustVault(t, s, vaultB)
	a, r := pair(vaultA, "a1", t0.Add(time.Hour))
	other, otherR := devPair(vaultA, devB, "a2", t0.Add(time.Hour))
	bAcc, bRef := pair(vaultB, "b1", t0.Add(time.Hour))
	for _, p := range [][2]store.Session{{a, r}, {other, otherR}, {bAcc, bRef}} {
		if err := s.LoginSessions(ctx, t0, p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	na, nr := pair("", "a3", t0.Add(time.Hour))
	if err := s.RotateRefresh(ctx, r.TokenHash, t0, na, nr); err != nil {
		t.Fatal(err)
	}
	// Someone replays the old refresh token.
	xa, xr := pair("", "a4", t0.Add(time.Hour))
	if err := s.RotateRefresh(ctx, r.TokenHash, t0, xa, xr); !errors.Is(err, store.ErrRefreshReuse) {
		t.Fatalf("reuse: %v", err)
	}
	for _, h := range []store.Hash{a.TokenHash, other.TokenHash, na.TokenHash, nr.TokenHash, xa.TokenHash} {
		if _, err := s.Session(ctx, h, t0); !errors.Is(err, store.ErrUnauthorized) {
			t.Fatal("a session of the vault survived refresh-token reuse")
		}
	}
	if _, err := s.Session(ctx, bAcc.TokenHash, t0); err != nil {
		t.Fatal("reuse on vault A ended vault B's session")
	}
}

// ---------------------------------------------------------------------------
// Devices

func testDeviceLogin(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	day1, day2 := t0, t0.Add(36*time.Hour)

	a, r := devPair(vaultA, devA, "a1", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, day1, a, r); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Session(ctx, a.TokenHash, t0); err != nil || got.DeviceID != devA {
		t.Fatalf("session device = %+v, %v", got, err)
	}
	b, rb := devPair(vaultA, devB, "b1", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, day2, b, rb); err != nil {
		t.Fatal(err)
	}
	a2, r2 := devPair(vaultA, devA, "a2", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, day2, a2, r2); err != nil {
		t.Fatal(err)
	}
	ds, err := s.Devices(ctx, vaultA)
	want := []store.Device{
		{ID: devA, CreatedDay: store.Day(day1), LastSeenDay: store.Day(day2)},
		{ID: devB, CreatedDay: store.Day(day2), LastSeenDay: store.Day(day2)},
	}
	if err != nil || len(ds) != 2 || ds[0] != want[0] || ds[1] != want[1] {
		t.Fatalf("Devices = %+v, %v", ds, err)
	}
	// A login without a device ID is refused and stores nothing.
	x, xr := devPair(vaultA, "", "no-device", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, day2, x, xr); err == nil {
		t.Fatal("login without a device ID stored")
	}
	if _, err := s.Session(ctx, x.TokenHash, t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("refused login stored a session")
	}
	// Unknown vault.
	u, ur := devPair(vaultB, devA, "u1", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, day1, u, ur); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("login on unknown vault: %v", err)
	}
	if ds, err := s.Devices(ctx, vaultB); err != nil || ds == nil || len(ds) != 0 {
		t.Fatalf("Devices of a vault without devices = %#v, %v (want empty, not nil)", ds, err)
	}
}

func testDeviceRefresh(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	a, r := devPair(vaultA, devA, "a1", t0.Add(72*time.Hour))
	if err := s.LoginSessions(ctx, t0, a, r); err != nil {
		t.Fatal(err)
	}
	// Refresh keeps the device and moves the last-seen day.
	later := t0.Add(50 * time.Hour)
	na, nr := pair("", "a2", t0.Add(72*time.Hour))
	if err := s.RotateRefresh(ctx, r.TokenHash, later, na, nr); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Session(ctx, nr.TokenHash, t0); err != nil || got.DeviceID != devA {
		t.Fatalf("rotated session device = %+v, %v", got, err)
	}
	if ds, _ := s.Devices(ctx, vaultA); len(ds) != 1 || ds[0].LastSeenDay != store.Day(later) {
		t.Fatalf("last seen not moved: %+v", ds)
	}
}

func testRevokeDevice(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	mustVault(t, s, vaultB)
	a, r := devPair(vaultA, devA, "a1", t0.Add(time.Hour))
	b, rb := devPair(vaultA, devB, "b1", t0.Add(time.Hour))
	other, otherR := devPair(vaultB, devA, "o1", t0.Add(time.Hour)) // same device ID, other vault
	for _, p := range [][2]store.Session{{a, r}, {b, rb}, {other, otherR}} {
		if err := s.LoginSessions(ctx, t0, p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.RevokeDevice(ctx, vaultA, devA, t0); err != nil {
		t.Fatal(err)
	}
	for _, h := range []store.Hash{a.TokenHash, r.TokenHash} {
		if _, err := s.Session(ctx, h, t0); !errors.Is(err, store.ErrUnauthorized) {
			t.Fatal("a session of the revoked device survived")
		}
	}
	for _, h := range []store.Hash{b.TokenHash, other.TokenHash} {
		if _, err := s.Session(ctx, h, t0); err != nil {
			t.Fatalf("revoke ended another device's or vault's session: %v", err)
		}
	}
	// A fresh login of the revoked device is refused and stores nothing.
	a2, r2 := devPair(vaultA, devA, "a2", t0.Add(time.Hour))
	if err := s.LoginSessions(ctx, t0, a2, r2); !errors.Is(err, store.ErrDeviceRevoked) {
		t.Fatalf("login of a revoked device: %v", err)
	}
	if _, err := s.Session(ctx, a2.TokenHash, t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("refused login stored a session")
	}
	ds, _ := s.Devices(ctx, vaultA)
	if len(ds) != 2 || !ds[0].Revoked || ds[1].Revoked {
		t.Fatalf("Devices after revoke = %+v", ds)
	}
	// Again: no error, nothing changes; unknown device / vault: ErrNotFound.
	if err := s.RevokeDevice(ctx, vaultA, devA, t0.Add(time.Hour)); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
	if err := s.RevokeDevice(ctx, vaultA, "d00000000000000000000000000000ff", t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown device: %v", err)
	}
	if err := s.RevokeDevice(ctx, vaultC, devA, t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown vault: %v", err)
	}
	// The revoked device's refresh token no longer rotates.
	na, nr := pair("", "after-revoke", t0.Add(time.Hour))
	if err := s.RotateRefresh(ctx, r.TokenHash, t0, na, nr); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatalf("refresh of a revoked device: %v", err)
	}
	// Deleting the vault removes its devices.
	if err := s.DeleteVault(ctx, vaultA); err != nil {
		t.Fatal(err)
	}
	if ds, err := s.Devices(ctx, vaultA); err != nil || len(ds) != 0 {
		t.Fatalf("devices after vault delete: %+v, %v", ds, err)
	}
}

// ---------------------------------------------------------------------------
// Records

func testPushPullByteExact(t *testing.T, s store.Store) {
	mustVault(t, s, vaultA)
	r := Rec(recID(1), vv(devA, uint64(18446744073709551615), devB, 1), 100)
	r.ModifiedAt = "2026-12-17T10:00:00.000000001Z" // nanosecond precision kept
	r.Deleted = true
	res := mustPush(t, s, vaultA, r)
	if len(res.Accepted) != 1 || len(res.Conflicts) != 0 || res.Seq != 1 {
		t.Fatalf("push = %+v", res)
	}
	got := pullAll(t, s, vaultA)
	if len(got) != 1 || got[0] != r {
		t.Fatalf("pulled %+v\nwant %+v", got, r)
	}
	if string(protocol.Marshal(got[0])) != string(protocol.Marshal(r)) {
		t.Fatal("wire bytes differ")
	}
}

func testPushRules(t *testing.T, s store.Store) {
	mustVault(t, s, vaultA)
	id := recID(7)
	v1 := Rec(id, vv(devA, 1), 50)
	mustPush(t, s, vaultA, v1)
	// Equal → accepted, nothing changes (idempotent retry).
	res := mustPush(t, s, vaultA, v1)
	if len(res.Accepted) != 1 || res.Seq != 1 {
		t.Fatalf("equal push: %+v", res)
	}
	// Newer → stored with the next seq.
	v2 := Rec(id, vv(devA, 2), 60)
	if res := mustPush(t, s, vaultA, v2); res.Seq != 2 || len(res.Accepted) != 1 {
		t.Fatalf("newer push: %+v", res)
	}
	// Older → conflict with the server row, nothing stored.
	res = mustPush(t, s, vaultA, v1)
	if len(res.Accepted) != 0 || len(res.Conflicts) != 1 || res.Conflicts[0] != v2 || res.Seq != 2 {
		t.Fatalf("older push: %+v", res)
	}
	// Concurrent → conflict.
	c := Rec(id, vv(devA, 1, devB, 1), 70)
	res = mustPush(t, s, vaultA, c)
	if len(res.Conflicts) != 1 || res.Conflicts[0] != v2 {
		t.Fatalf("concurrent push: %+v", res)
	}
	// Mixed push: one accepted, one conflict; seq only for the stored one.
	n := Rec(recID(8), vv(devB, 1), 50)
	res = mustPush(t, s, vaultA, v1, n)
	if len(res.Accepted) != 1 || res.Accepted[0] != n.ID || len(res.Conflicts) != 1 || res.Seq != 3 {
		t.Fatalf("mixed push: %+v", res)
	}
	v, _ := s.Vault(context.Background(), vaultA)
	if v.Seq != 3 || v.RecordCount != 2 {
		t.Fatalf("vault counters: %+v", v)
	}
	// Other vault doesn't see them.
	mustVault(t, s, vaultB)
	if rows := pullAll(t, s, vaultB); len(rows) != 0 {
		t.Fatal("rows leaked into another vault")
	}
	if _, err := push(t, s, "c0000000000000000000000000000000", store.Limits{}, n); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("push to unknown vault: %v", err)
	}
}

func testPushAllOrNothing(t *testing.T, s store.Store) {
	mustVault(t, s, vaultA)
	l := store.Limits{MaxRecords: 100, MaxRecordBytes: 200 + protocol.WrappedKeySize, MaxVaultBytes: 1 << 20}
	ok1, ok2 := Rec(recID(1), vv(devA, 1), 100), Rec(recID(2), vv(devA, 1), 100)
	big := Rec(recID(3), vv(devA, 1), 201)
	if _, err := push(t, s, vaultA, l, ok1, ok2, big); !errors.Is(err, store.ErrQuota) {
		t.Fatalf("oversized row: %v", err)
	}
	if rows := pullAll(t, s, vaultA); len(rows) != 0 {
		t.Fatal("rows stored by a refused push")
	}
	v, _ := s.Vault(context.Background(), vaultA)
	if v.Seq != 0 || v.RecordCount != 0 || v.ByteCount != 0 {
		t.Fatalf("counters changed by a refused push: %+v", v)
	}
}

func testQuotas(t *testing.T, s store.Store) {
	mustVault(t, s, vaultA)
	per := int64(100 + protocol.WrappedKeySize)
	l := store.Limits{MaxRecords: 3, MaxRecordBytes: 1000, MaxVaultBytes: 3 * per}
	mustPushL := func(recs ...protocol.Record) {
		t.Helper()
		if _, err := push(t, s, vaultA, l, recs...); err != nil {
			t.Fatal(err)
		}
	}
	mustPushL(Rec(recID(1), vv(devA, 1), 100), Rec(recID(2), vv(devA, 1), 100), Rec(recID(3), vv(devA, 1), 100))
	// Count full: a new record is refused, all or nothing.
	if _, err := push(t, s, vaultA, l, Rec(recID(1), vv(devA, 2), 100), Rec(recID(4), vv(devA, 1), 50)); !errors.Is(err, store.ErrQuota) {
		t.Fatalf("over record count: %v", err)
	}
	if rows := pullAll(t, s, vaultA); len(rows) != 3 || rows[0].VV != vv(devA, 1) {
		t.Fatal("refused push changed something")
	}
	// Edits within the limits still work when full (same size, smaller).
	mustPushL(Rec(recID(1), vv(devA, 2), 100), Rec(recID(2), vv(devA, 2), 50))
	// Growing past the byte limit is refused; growing back within it works.
	if _, err := push(t, s, vaultA, l, Rec(recID(3), vv(devA, 2), 151)); !errors.Is(err, store.ErrQuota) {
		t.Fatalf("over vault bytes: %v", err)
	}
	mustPushL(Rec(recID(3), vv(devA, 2), 150))
	v, _ := s.Vault(context.Background(), vaultA)
	if v.ByteCount != 3*per || v.RecordCount != 3 {
		t.Fatalf("counters: %+v", v)
	}
	// An operator lowers the limits: an edit that doesn't grow the vault still works.
	low := store.Limits{MaxRecords: 1, MaxRecordBytes: 1000, MaxVaultBytes: per}
	if _, err := push(t, s, vaultA, low, Rec(recID(2), vv(devA, 3), 45)); err != nil {
		t.Fatalf("shrinking edit over lowered limits: %v", err)
	}
}

func testPullPaging(t *testing.T, s store.Store) {
	mustVault(t, s, vaultA)
	for i := 1; i <= 10; i++ {
		mustPush(t, s, vaultA, Rec(recID(i), vv(devA, 1), 100))
	}
	mustPush(t, s, vaultA, Rec(recID(3), vv(devA, 2), 100)) // seq 11, moves to the end
	ctx := context.Background()
	var (
		ids   []string
		since int64
	)
	for page := 0; ; page++ {
		rows, seq, more, err := s.Pull(ctx, vaultA, since, 4, 1<<20)
		if err != nil || page > 10 {
			t.Fatal(err)
		}
		for _, r := range rows {
			ids = append(ids, r.ID)
		}
		if len(rows) > 0 && seq <= since {
			t.Fatal("seq went backwards")
		}
		since = seq
		if !more {
			break
		}
	}
	want := []string{recID(1), recID(2), recID(4), recID(5), recID(6), recID(7), recID(8), recID(9), recID(10), recID(3)}
	if strings.Join(ids, ",") != strings.Join(want, ",") || since != 11 {
		t.Fatalf("pulled %v (seq %d)", ids, since)
	}
	// Byte limit: at least one row per page, never more than maxBytes after the first.
	per := int64(100 + protocol.WrappedKeySize)
	rows, _, more, _ := s.Pull(ctx, vaultA, 0, 100, 2*per)
	if len(rows) != 2 || !more {
		t.Fatalf("byte-limited page: %d rows, more=%v", len(rows), more)
	}
	rows, _, _, _ = s.Pull(ctx, vaultA, 0, 100, 1)
	if len(rows) != 1 {
		t.Fatalf("tiny byte limit: %d rows", len(rows))
	}
	rows, seq, more, _ := s.Pull(ctx, vaultA, 11, 100, 1<<20)
	if len(rows) != 0 || seq != 11 || more {
		t.Fatalf("pull past the end: %d, %d, %v", len(rows), seq, more)
	}
}

func testDeleteVault(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	mustVault(t, s, vaultB)
	mustPush(t, s, vaultA, Rec(recID(1), vv(devA, 1), 50), Rec(recID(2), vv(devA, 1), 50))
	mustPush(t, s, vaultB, Rec(recID(1), vv(devA, 1), 50))
	a, r := pair(vaultA, "x", t0.Add(time.Hour))
	b, br := pair(vaultB, "y", t0.Add(time.Hour))
	for _, p := range [][2]store.Session{{a, r}, {b, br}} {
		if err := s.LoginSessions(ctx, t0, p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteVault(ctx, vaultA); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Vault(ctx, vaultA); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("vault still there")
	}
	if rows, _, _, _ := s.Pull(ctx, vaultA, 0, 100, 1<<20); len(rows) != 0 {
		t.Fatal("records survived")
	}
	if _, err := s.Session(ctx, a.TokenHash, t0); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("session survived")
	}
	if len(pullAll(t, s, vaultB)) != 1 {
		t.Fatal("other vault lost records")
	}
	if _, err := s.Session(ctx, b.TokenHash, t0); err != nil {
		t.Fatal("other vault lost its session")
	}
	if err := s.DeleteVault(ctx, vaultA); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	// The ID can be registered again (with a new invite).
	mustVault(t, s, vaultA)
}

func testDeleteExpired(t *testing.T, s store.Store) {
	ctx := context.Background()
	mustVault(t, s, vaultA)
	a, r := pair(vaultA, "s", t0)
	if err := s.LoginSessions(ctx, t0, a, r); err != nil {
		t.Fatal(err)
	}
	mustInvite(t, s, "exp", "tok-exp", t0)
	if err := s.DeleteExpired(ctx, t0.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	invs, _ := s.Invites(ctx)
	for _, inv := range invs {
		if inv.ID == "exp" {
			t.Fatal("expired unused invite kept")
		}
	}
	if len(invs) != 1 {
		t.Fatalf("used invite of the vault must stay listed: %+v", invs)
	}
	if _, err := s.Session(ctx, r.TokenHash, t0.Add(-time.Hour)); !errors.Is(err, store.ErrUnauthorized) {
		t.Fatal("expired session kept")
	}
}
