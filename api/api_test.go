package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/policy"
	"github.com/devlancehq/vossken_server/store"
)

const devB = "d000000000000000000000000000000b"

func vvOf(pairs ...any) string {
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%q:%d", pairs[i], pairs[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

func recID(n int) string { return fmt.Sprintf("%032x", n) }

const devA = "d000000000000000000000000000000a"

func TestInfoAndHealth(t *testing.T) {
	e := newEnv(t)
	r := e.do("GET", protocol.PathInfo, "", nil)
	e.want(r, 200, "")
	if got := string(r.body); got != `{"api":1,"minClientApi":1}` {
		t.Fatalf("info %s", got)
	}
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("missing response headers")
	}
	r = e.do("GET", protocol.PathHealth, "", nil)
	if r.status != 200 || string(r.body) != "ok" {
		t.Fatalf("health %d %s", r.status, r.body)
	}
}

func TestUnknownRoutes(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct{ method, path string }{
		{"GET", "/"}, {"GET", "/v2/info"}, {"POST", protocol.PathInfo}, {"GET", "/v1//info"},
		{"GET", "/v1/info/"}, {"GET", "/v1/./info"}, {"PATCH", "/v1/info"}, {"GET", "/v1/vaults/x/../../info"},
	} {
		r := e.do(c.method, c.path, "", nil)
		if r.status != 404 || !bytes.Equal(r.body, protocol.Marshal(protocol.NewError(protocol.CodeNotFound))) {
			t.Errorf("%s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
}

func TestRegisterAndLogin(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	r := e.do("GET", vaultPath(protocol.PathVault, d.vaultID), d.access, nil)
	e.want(r, 200, "")
	v := decode[protocol.VaultResponse](e, r)
	if v.Header != d.header || v.Seq != 0 {
		t.Fatalf("vault %+v", v)
	}
	// Same vault ID again (another invite) → 409.
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, e.newInvite())), 409, protocol.CodeConflict)
}

func TestRegisterInviteRules(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	notAllowed := func(tok string) {
		t.Helper()
		e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(e.newDevice(), tok)), 403, protocol.CodeSignUpNotAllowed)
	}
	// No / malformed / unknown invite.
	notAllowed("")
	notAllowed("short")
	notAllowed(protocol.NewToken())
	// Used.
	used := e.newInvite()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(e.newDevice(), used)), 201, "")
	notAllowed(used)
	// Revoked.
	revoked := e.newInvite()
	list, _ := e.st.Invites(ctx)
	for _, inv := range list {
		if inv.UsedAt.IsZero() {
			if err := e.st.RevokeInvite(ctx, inv.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	notAllowed(revoked)
	// Expired.
	expired := e.newInvite()
	e.clock.Add(8 * 24 * time.Hour)
	notAllowed(expired)

	// A bad signature never consumes or reveals the invite: 400, and the invite still works.
	e.clock.Add(-8 * 24 * time.Hour)
	good := e.newInvite()
	d := e.newDevice()
	req := e.registerReq(d, good)
	other := e.newDevice()
	req.Signature = e.registerReq(other, good).Signature
	e.want(e.do("POST", protocol.PathVaults, "", req), 400, protocol.CodeBadRequest)
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, good)), 201, "")
}

// rawRegister signs a register message built by hand (protocol.RegisterMessage refuses the
// inputs these tests need).
func (e *env) rawRegister(d *device, vaultID, header, inviteToken string) protocol.RegisterRequest {
	sum := sha256.Sum256([]byte(header))
	msg := "vossken-register-v1|" + testOrigin + "|" + vaultID + "|" + hex.EncodeToString(sum[:])
	return protocol.RegisterRequest{
		Header: header, InviteToken: inviteToken, PublicKey: d.pub,
		Signature: protocol.EncodeBase64(ed25519.Sign(d.priv, []byte(msg))), VaultID: vaultID,
	}
}

func TestRegisterChecksHeader(t *testing.T) {
	e := newEnv(t)
	d := e.newDevice()
	// Header of another vault ID (correctly signed).
	e.want(e.do("POST", protocol.PathVaults, "", e.rawRegister(d, newID(), d.header, e.newInvite())), 400, protocol.CodeBadRequest)
	// KDF params outside the client's limits.
	h, _ := protocol.ParseHeader(d.header)
	h.KDF.Time = 1
	e.want(e.do("POST", protocol.PathVaults, "", e.rawRegister(d, d.vaultID, protocol.EncodeHeader(h), e.newInvite())), 400, protocol.CodeBadRequest)
	// Not canonical (whitespace).
	e.want(e.do("POST", protocol.PathVaults, "", e.rawRegister(d, d.vaultID, d.header+" ", e.newInvite())), 400, protocol.CodeBadRequest)
	// Control: the same helper with good values works.
	e.want(e.do("POST", protocol.PathVaults, "", e.rawRegister(d, d.vaultID, d.header, e.newInvite())), 201, "")
}

func TestRegisterClosedPolicy(t *testing.T) {
	e := newEnv(t, withSignUp(policy.SignUpClosed))
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(e.newDevice(), e.newInvite())), 403, protocol.CodeSignUpNotAllowed)
}

func TestInviteOnceUnderParallelRegisters(t *testing.T) {
	e := newEnv(t)
	tok := e.newInvite()
	const n = 12
	statuses := make([]int, n)
	reqs := make([]protocol.RegisterRequest, n)
	for i := range reqs {
		reqs[i] = e.registerReq(e.newDevice(), tok)
	}
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i] = e.do("POST", protocol.PathVaults, "", reqs[i]).status
		}()
	}
	wg.Wait()
	created := 0
	for _, s := range statuses {
		switch s {
		case 201:
			created++
		case 403:
		default:
			t.Fatalf("status %d", s)
		}
	}
	if created != 1 {
		t.Fatalf("%d vaults created with one invite", created)
	}
	if n, _ := e.st.CountVaults(context.Background()); n != 1 {
		t.Fatalf("%d vaults stored", n)
	}
}

func TestLoginReplayAndNonces(t *testing.T) {
	e := newEnv(t)
	d := e.registered()

	// Replay: the same signed login twice.
	req := e.loginReq(d, e.nonce(d.vaultID), testOrigin)
	e.setTokens(d, e.do("POST", protocol.PathLogin, "", req))
	e.want(e.do("POST", protocol.PathLogin, "", req), 401, protocol.CodeUnauthorized)

	// Expired nonce.
	req = e.loginReq(d, e.nonce(d.vaultID), testOrigin)
	e.clock.Add(protocol.NonceLifetimeSec*time.Second + time.Second)
	e.want(e.do("POST", protocol.PathLogin, "", req), 401, protocol.CodeUnauthorized)

	// Made-up nonce.
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(d, protocol.NewNonce(), testOrigin)), 401, protocol.CodeUnauthorized)

	// Wrong origin in the signed message.
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), "https://evil.example.test")), 401, protocol.CodeUnauthorized)

	// Wrong prefix: a register signature can't be used to log in.
	n := e.nonce(d.vaultID)
	reg := e.registerReq(d, "")
	e.want(e.do("POST", protocol.PathLogin, "", protocol.LoginRequest{DeviceID: d.id, Nonce: n, Signature: reg.Signature, VaultID: d.vaultID}), 401, protocol.CodeUnauthorized)

	// Nonce of vault A used for vault B (with B's key).
	other := e.registered()
	nA := e.nonce(d.vaultID)
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(other, nA, testOrigin)), 401, protocol.CodeUnauthorized)
	// A failed try writes nothing, so the right signature still works with that nonce, once.
	ok := e.loginReq(d, nA, testOrigin)
	e.setTokens(d, e.do("POST", protocol.PathLogin, "", ok))
	e.want(e.do("POST", protocol.PathLogin, "", ok), 401, protocol.CodeUnauthorized)

	// Another vault's key for this vault.
	imposter := &device{id: d.id, vaultID: d.vaultID, priv: other.priv}
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(imposter, e.nonce(d.vaultID), testOrigin)), 401, protocol.CodeUnauthorized)

	// A login for an unknown vault looks like a wrong signature.
	ghost := e.newDevice()
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(ghost, e.nonce(ghost.vaultID), testOrigin)), 401, protocol.CodeUnauthorized)
}

func TestTokens(t *testing.T) {
	e := newEnv(t)
	a := e.registered()
	b := e.registered()

	// Token of vault A on vault B → 403.
	e.want(e.do("GET", vaultPath(protocol.PathVault, b.vaultID), a.access, nil), 403, protocol.CodeForbidden)
	e.want(e.do("GET", vaultPath(protocol.PathItems, b.vaultID)+"?since=0", a.access, nil), 403, protocol.CodeForbidden)
	// Refresh token used as access token, garbage, none → 401.
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), a.refresh, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), "x", nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), "", nil), 401, protocol.CodeUnauthorized)
	// Bad vault ID in the path → 400.
	e.want(e.do("GET", vaultPath(protocol.PathVault, "nothex"), a.access, nil), 400, protocol.CodeBadRequest)

	// Access token expires.
	e.clock.Add(16 * time.Minute)
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), a.access, nil), 401, protocol.CodeUnauthorized)
	// Refresh → new pair, works.
	e.setTokens(a, e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: a.refresh}))
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), a.access, nil), 200, "")

	// Logout ends access and refresh of this login only.
	e.login(b)
	e.want(e.do("POST", protocol.PathLogout, b.access, nil), 204, "")
	e.want(e.do("GET", vaultPath(protocol.PathVault, b.vaultID), b.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: b.refresh}), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, a.vaultID), a.access, nil), 200, "")
}

func TestRefreshReuseEndsAllSessions(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	second := e.as(d, newID())
	e.login(second) // another device of the same vault

	old := d.refresh
	e.setTokens(d, e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: old}))
	// The old refresh token comes back (stolen copy) → 401, and every session of the vault ends.
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: old}), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), d.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: d.refresh}), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), second.access, nil), 401, protocol.CodeUnauthorized)
	// A fresh login still works.
	e.login(d)
}

func TestChangeHeader(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	other := e.as(d, newID())
	e.login(other)
	path := vaultPath(protocol.PathHeader, d.vaultID)

	// Only headerRev = current + 1 is accepted (rollback guard).
	for _, rev := range []uint64{1, 3, 0} {
		req, _ := e.changeHeaderReq(d, rev)
		if rev == 0 {
			// rev 0 is not even a valid header.
			e.want(e.do("PUT", path, d.access, req), 400, protocol.CodeBadRequest)
			continue
		}
		e.want(e.do("PUT", path, d.access, req), 409, protocol.CodeConflict)
	}

	// Tampered body: signature over another header.
	req, _ := e.changeHeaderReq(d, 2)
	req2, _ := e.changeHeaderReq(d, 2)
	req.Header = req2.Header
	e.want(e.do("PUT", path, d.access, req), 403, protocol.CodeForbidden)
	// Tampered public key.
	req, _ = e.changeHeaderReq(d, 2)
	req.PublicKey = req2.PublicKey
	e.want(e.do("PUT", path, d.access, req), 403, protocol.CodeForbidden)
	// Signature for the other action.
	req, _ = e.changeHeaderReq(d, 2)
	req.Signature = e.sign(d, req.Nonce, protocol.ActionDeleteVault, req.SignedBody())
	e.want(e.do("PUT", path, d.access, req), 403, protocol.CodeForbidden)
	// Header of another vault.
	req, _ = e.changeHeaderReq(d, 2)
	req.Header = headerFor(newID(), 2, make([]byte, 16))
	e.want(e.do("PUT", path, d.access, req), 400, protocol.CodeBadRequest)

	// The real change: 204, every session ends, old key can't log in, new key can.
	req, newPriv := e.changeHeaderReq(d, 2)
	e.want(e.do("PUT", path, d.access, req), 204, "")
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), d.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), other.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: other.refresh}), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), testOrigin)), 401, protocol.CodeUnauthorized)
	d.priv = newPriv
	e.login(d)
	r := e.do("GET", vaultPath(protocol.PathVault, d.vaultID), d.access, nil)
	if v := decode[protocol.VaultResponse](e, r); v.Header != req.Header {
		t.Fatal("header not stored byte-exact")
	}
	// Replaying the accepted change → the nonce is spent (403), and its rev is no longer +1.
	e.want(e.do("PUT", path, d.access, req), 403, protocol.CodeForbidden)
	req3, _ := e.changeHeaderReq(d, 2)
	e.want(e.do("PUT", path, d.access, req3), 409, protocol.CodeConflict)
	req3, _ = e.changeHeaderReq(d, 3)
	e.want(e.do("PUT", path, d.access, req3), 204, "")
}

func TestDeleteVault(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	keep := e.registered()
	e.want(e.push(d, rec(recID(1), vvOf(devA, 1), 100)), 200, "")
	e.want(e.push(keep, rec(recID(1), vvOf(devA, 1), 100)), 200, "")
	path := vaultPath(protocol.PathVault, d.vaultID)

	// Missing / wrong signature → 403, nothing deleted.
	n := e.nonce(d.vaultID)
	bad := protocol.DeleteVaultRequest{Nonce: n}
	bad.Signature = e.sign(d, n, protocol.ActionChangeHeader, bad.SignedBody())
	e.want(e.do("DELETE", path, d.access, bad), 403, protocol.CodeForbidden)
	// Token of another vault → 403.
	n = e.nonce(d.vaultID)
	req := protocol.DeleteVaultRequest{Nonce: n}
	req.Signature = e.sign(d, n, protocol.ActionDeleteVault, req.SignedBody())
	e.want(e.do("DELETE", path, keep.access, req), 403, protocol.CodeForbidden)
	e.want(e.do("GET", path, d.access, nil), 200, "")

	prelogin := vaultPath(protocol.PathPrelogin, d.vaultID)
	before := e.do("GET", prelogin, "", nil)
	e.want(e.do("DELETE", path, d.access, req), 204, "")
	// Everything of the vault is gone: tokens, rows, login.
	e.want(e.do("GET", path, d.access, nil), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: d.refresh}), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), testOrigin)), 401, protocol.CodeUnauthorized)
	if _, err := e.st.Vault(context.Background(), d.vaultID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("vault still there: %v", err)
	}
	rows, _, _, err := e.st.Pull(context.Background(), d.vaultID, 0, 1000, 1<<20)
	if err != nil || len(rows) != 0 {
		t.Fatalf("rows left: %d %v", len(rows), err)
	}
	// Prelogin now answers like for any unknown vault (fake salt, not the old one).
	after := e.do("GET", prelogin, "", nil)
	if bytes.Equal(before.body, after.body) {
		t.Fatal("prelogin still answers with the deleted vault's salt")
	}
	// The other vault is untouched.
	if got := e.pull(keep, 0); len(got.Records) != 1 {
		t.Fatal("other vault lost rows")
	}
}

func TestPushPull(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	r1 := rec(recID(1), vvOf(devA, 1), 100)
	r1.ModifiedAt = "2026-12-17T10:00:00.1Z" // byte-exact: nothing re-formats it
	r2 := rec(recID(2), vvOf(devA, 2, devB, 1), 60)
	r2.Deleted = true

	r := e.push(d, r1, r2)
	e.want(r, 200, "")
	pr := decode[protocol.PushResponse](e, r)
	if len(pr.Accepted) != 2 || len(pr.Conflicts) != 0 || pr.Seq != 2 {
		t.Fatalf("push %+v", pr)
	}
	got := e.pull(d, 0)
	if got.Seq != 2 || got.More || len(got.Records) != 2 || got.Records[0] != r1 || got.Records[1] != r2 {
		t.Fatalf("pull %+v", got)
	}
	if got := e.pull(d, 2); len(got.Records) != 0 || got.Seq != 2 {
		t.Fatalf("pull since 2: %+v", got)
	}

	// Equal → accepted again (idempotent), no new seq.
	pr = decode[protocol.PushResponse](e, e.push(d, r1))
	if len(pr.Accepted) != 1 || pr.Seq != 2 {
		t.Fatalf("idempotent push %+v", pr)
	}
	// Older and concurrent → conflict with the server row (byte-exact), nothing stored.
	older := rec(recID(2), vvOf(devA, 1), 70)
	conc := rec(recID(1), vvOf(devB, 1), 70)
	pr = decode[protocol.PushResponse](e, e.push(d, older, conc))
	if len(pr.Accepted) != 0 || len(pr.Conflicts) != 2 || pr.Conflicts[0] != r2 || pr.Conflicts[1] != r1 || pr.Seq != 2 {
		t.Fatalf("conflict push %+v", pr)
	}
	// Newer → accepted, seq moves.
	newer := rec(recID(1), vvOf(devA, 2), 80)
	pr = decode[protocol.PushResponse](e, e.push(d, newer))
	if len(pr.Accepted) != 1 || pr.Seq != 3 {
		t.Fatalf("newer push %+v", pr)
	}

	// Paging with limit.
	path := vaultPath(protocol.PathItems, d.vaultID)
	r = e.do("GET", path+"?since=0&limit=1", d.access, nil)
	page := decode[protocol.PullResponse](e, r)
	if len(page.Records) != 1 || !page.More {
		t.Fatalf("page %+v", page)
	}

	// Query rules.
	for _, q := range []string{"", "?since=-1", "?since=01", "?since=x", "?since=0&limit=0", "?since=0&limit=1001",
		"?since=0&since=1", "?since=0&x=1", "?limit=5", "?since=0&limit=05"} {
		e.want(e.do("GET", path+q, d.access, nil), 400, protocol.CodeBadRequest)
	}
	// Bad records → 400 (duplicate IDs, bad id, empty push).
	e.want(e.push(d, r1, r1), 400, protocol.CodeBadRequest)
	bad := r1
	bad.ID = "zz"
	e.want(e.push(d, bad), 400, protocol.CodeBadRequest)
	e.want(e.push(d), 400, protocol.CodeBadRequest)
	bad = r1
	bad.ModifiedAt = "2026-12-17T10:00:00.100Z" // not what core writes
	e.want(e.push(d, bad), 400, protocol.CodeBadRequest)
}

// A push needs a signature by the vault's current login key: an access token alone
// can't write.
func TestPushNeedsSignature(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	other := e.registered()
	path := vaultPath(protocol.PathItems, d.vaultID)
	r1 := rec(recID(1), vvOf(devA, 1), 100)

	unsigned := protocol.PushRequest{Records: []protocol.Record{r1}}
	e.want(e.do("POST", path, d.access, unsigned), 403, protocol.CodeForbidden)
	// Another vault's key, and a signature made for another vault.
	wrongKey := e.pushReq(&device{id: d.id, vaultID: d.vaultID, priv: other.priv}, r1)
	e.want(e.do("POST", path, d.access, wrongKey), 403, protocol.CodeForbidden)
	otherVault := e.pushReq(other, r1)
	e.want(e.do("POST", path, d.access, otherVault), 403, protocol.CodeForbidden)
	// Rows swapped after signing.
	swapped := e.pushReq(d, r1)
	swapped.Records = []protocol.Record{rec(recID(2), vvOf(devA, 1), 100)}
	e.want(e.do("POST", path, d.access, swapped), 403, protocol.CodeForbidden)
	if got := e.pull(d, 0); len(got.Records) != 0 {
		t.Fatalf("refused pushes stored rows: %+v", got.Records)
	}

	// Signed: stored. The same signed push again changes nothing.
	ok := e.pushReq(d, r1)
	e.want(e.do("POST", path, d.access, ok), 200, "")
	pr := decode[protocol.PushResponse](e, e.do("POST", path, d.access, ok))
	if len(pr.Accepted) != 1 || len(e.pull(d, 0).Records) != 1 {
		t.Fatalf("replayed push = %+v", pr)
	}

	// After a password change the old key no longer signs pushes.
	oldKey := *d
	req, newPriv := e.changeHeaderReq(d, 2)
	e.want(e.do("PUT", vaultPath(protocol.PathHeader, d.vaultID), d.access, req), 204, "")
	d.priv = newPriv
	e.login(d)
	r2 := rec(recID(1), vvOf(devA, 2), 100)
	e.want(e.do("POST", path, d.access, e.pushReq(&oldKey, r2)), 403, protocol.CodeForbidden)
	e.want(e.push(d, r2), 200, "")
}

func TestQuotas(t *testing.T) {
	limits := store.Limits{MaxRecords: 3, MaxRecordBytes: 2000, MaxVaultBytes: 4000}
	e := newEnv(t, withLimits(limits), withBody(1<<20))
	d := e.registered()

	// Too many records in one push → 413, nothing stored.
	var recs []protocol.Record
	for i := range 4 {
		recs = append(recs, rec(recID(i+1), vvOf(devA, 1), 100))
	}
	e.want(e.push(d, recs...), 413, protocol.CodeQuotaExceeded)
	if got := e.pull(d, 0); len(got.Records) != 0 || got.Seq != 0 {
		t.Fatal("rows stored after 413")
	}
	// One record too large → 413 for the whole push.
	e.want(e.push(d, rec(recID(1), vvOf(devA, 1), 100), rec(recID(2), vvOf(devA, 1), 3000)), 413, protocol.CodeQuotaExceeded)
	if got := e.pull(d, 0); len(got.Records) != 0 {
		t.Fatal("rows stored after 413")
	}
	// Vault bytes.
	e.want(e.push(d, rec(recID(1), vvOf(devA, 1), 1500), rec(recID(2), vvOf(devA, 1), 1500)), 200, "")
	e.want(e.push(d, rec(recID(3), vvOf(devA, 1), 1500)), 413, protocol.CodeQuotaExceeded)
	// Edits within the limits still work when full.
	e.want(e.push(d, rec(recID(1), vvOf(devA, 2), 1000)), 200, "")
}

func TestBodyLimits(t *testing.T) {
	e := newEnv(t, withBody(1<<20))
	d := e.registered()
	// Push larger than the body limit → 413 before parsing.
	big := make([]protocol.Record, 0, 20)
	for i := range 20 {
		big = append(big, rec(recID(i+1), vvOf(devA, 1), 64<<10))
	}
	e.want(e.push(d, big...), 413, protocol.CodeQuotaExceeded)
	if got := e.pull(d, 0); len(got.Records) != 0 {
		t.Fatal("rows stored after 413")
	}
	// Small endpoints refuse large bodies with 400.
	huge := append([]byte(`{"vaultId":"`), bytes.Repeat([]byte("a"), 20<<10)...)
	huge = append(huge, `"}`...)
	e.want(e.do("POST", protocol.PathChallenge, "", huge), 400, protocol.CodeBadRequest)
}

func TestStrictJSON(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	id := d.vaultID
	deep := strings.Repeat(`{"a":`, 200) + "1" + strings.Repeat("}", 200)
	for name, body := range map[string]string{
		"duplicate key":  `{"vaultId":"` + id + `","vaultId":"` + id + `"}`,
		"unknown key":    `{"vaultId":"` + id + `","x":1}`,
		"other case":     `{"VaultId":"` + id + `"}`,
		"whitespace":     `{ "vaultId":"` + id + `"}`,
		"trailing data":  `{"vaultId":"` + id + `"}{}`,
		"deeply nested":  deep,
		"array":          `[]`,
		"escaped":        `{"vaultId":"` + "\\u00" + fmt.Sprintf("%x", id[0]) + id[1:] + `"}`,
		"invalid utf-8":  "{\"vaultId\":\"\xff\"}",
		"empty":          ``,
		"number as text": `{"vaultId":1}`,
	} {
		r := e.do("POST", protocol.PathChallenge, "", []byte(body))
		if r.status != 400 {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	// Wrong content type.
	req := protocol.Marshal(protocol.ChallengeRequest{VaultID: id})
	r := e.doCT("POST", protocol.PathChallenge, "text/plain", req)
	if r.status != 400 {
		t.Fatalf("content type: %d", r.status)
	}
	// Deeply nested push body.
	e.want(e.do("POST", vaultPath(protocol.PathItems, id), d.access, []byte(`{"records":[`+deep+`]}`)), 400, protocol.CodeBadRequest)
}

func TestPreloginUnknownVaultLooksReal(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	real := decode[protocol.PreloginResponse](e, e.do("GET", vaultPath(protocol.PathPrelogin, d.vaultID), "", nil))
	h, _ := protocol.ParseHeader(d.header)
	if real.KDF != h.KDF || real.Salt != h.Salt {
		t.Fatal("real prelogin does not answer the header's params")
	}

	ghost := newID()
	e.remember(ghost)
	r1 := e.do("GET", vaultPath(protocol.PathPrelogin, ghost), "", nil)
	r2 := e.do("GET", vaultPath(protocol.PathPrelogin, ghost), "", nil)
	e.want(r1, 200, "")
	if !bytes.Equal(r1.body, r2.body) {
		t.Fatal("fake answer not stable")
	}
	fake := decode[protocol.PreloginResponse](e, r1)
	salt, err := protocol.DecodeBase64(fake.Salt)
	if err != nil || len(salt) != 16 || fake.KDF != protocol.DefaultKDF() {
		t.Fatalf("fake answer %+v", fake)
	}
	if len(r1.body) != len(e.do("GET", vaultPath(protocol.PathPrelogin, d.vaultID), "", nil).body) {
		t.Fatal("fake answer has another length than a real one")
	}
	for _, k := range []string{"Content-Type", "Cache-Control", "Content-Length"} {
		if r1.header.Get(k) == "" {
			t.Fatalf("missing %s", k)
		}
	}
	// Another ID → another salt; the same ID under another server secret → another salt.
	other := decode[protocol.PreloginResponse](e, e.do("GET", vaultPath(protocol.PathPrelogin, newID()), "", nil))
	if other.Salt == fake.Salt {
		t.Fatal("fake salt does not depend on the vault ID")
	}
	e2 := newEnv(t)
	if decode[protocol.PreloginResponse](e2, e2.do("GET", vaultPath(protocol.PathPrelogin, ghost), "", nil)).Salt == fake.Salt {
		t.Fatal("fake salt does not depend on the server secret")
	}
	// Challenge also answers for unknown vaults.
	e.nonce(ghost)
	e.want(e.do("GET", vaultPath(protocol.PathPrelogin, "XYZ"), "", nil), 400, protocol.CodeBadRequest)
}

// Only failures count. Once an address or a vault has failed too often, further failures
// get 429, but correct requests are still served, so nobody is locked out by others.
func TestRateLimits(t *testing.T) {
	e := newEnv(t, withRates(4, 2))
	d := e.registered()
	stranger := &device{id: newID(), vaultID: d.vaultID, priv: e.newDevice().priv}
	bad := func() resp { return e.loginAs(stranger) }

	// Challenges are never limited.
	for range 10 {
		e.nonce(d.vaultID)
	}
	// Per vault: 2 failures a minute, then 429.
	e.want(bad(), 401, protocol.CodeUnauthorized)
	e.want(bad(), 401, protocol.CodeUnauthorized)
	r := bad()
	e.want(r, 429, protocol.CodeTooManyRequests)
	if ra := r.header.Get("Retry-After"); ra == "" || ra == "0" {
		t.Fatalf("Retry-After %q", ra)
	}
	// The owner still logs in and refreshes.
	e.login(d)
	e.setTokens(d, e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: d.refresh}))
	// Per address: 4 failed refreshes a minute; a valid one still works afterwards.
	for i := range 5 {
		code, status := protocol.CodeUnauthorized, 401
		if i == 4 {
			code, status = protocol.CodeTooManyRequests, 429
		}
		e.want(e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: protocol.NewToken()}), status, code)
	}
	e.setTokens(d, e.do("POST", protocol.PathRefresh, "", protocol.RefreshRequest{RefreshToken: d.refresh}))
	// Bad tokens on vault routes count too; a valid token still works.
	for range 5 {
		e.do("GET", vaultPath(protocol.PathVault, d.vaultID), protocol.NewToken(), nil)
	}
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), protocol.NewToken(), nil), 429, protocol.CodeTooManyRequests)
	e.want(e.do("GET", vaultPath(protocol.PathVault, d.vaultID), d.access, nil), 200, "")
	// Failures are forgotten with time.
	e.clock.Add(time.Minute)
	e.want(bad(), 401, protocol.CodeUnauthorized)
}

// With the default rates, turning on sync (a login that fails, register, login) and two
// more devices joining right after it are not rate limited.
func TestSetupThenJoinIsNotRateLimited(t *testing.T) {
	e := newEnv(t, withRates(30, 10))
	d := e.newDevice()
	e.want(e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), testOrigin)), 401, protocol.CodeUnauthorized)
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, e.newInvite())), 201, "")
	e.login(d)
	for range 2 {
		joined := e.as(d, newID())
		e.want(e.do("GET", vaultPath(protocol.PathPrelogin, d.vaultID), "", nil), 200, "")
		e.login(joined)
	}
}

func TestPanicRecovered(t *testing.T) {
	e := newEnv(t)
	e.srv.mux.HandleFunc("GET /v1/panic", func(http.ResponseWriter, *http.Request) {
		panic("secret-in-panic-value")
	})
	e.remember("secret-in-panic-value")
	e.want(e.do("GET", "/v1/panic", "", nil), 500, protocol.CodeInternal)
	if !strings.Contains(e.logs.String(), "panic recovered") {
		t.Fatal("panic not logged")
	}
}

// TestLogLines checks the log format directly: route templates, never values.
func TestLogLines(t *testing.T) {
	e := newEnv(t)
	d := e.registered()
	e.want(e.push(d, rec(recID(1), vvOf(devA, 1), 100)), 200, "")
	e.pull(d, 0)
	logs := e.logs.String()
	for _, want := range []string{"route=\"GET /v1/vaults/{id}/items\"", "route=\"POST /v1/vaults\"", "status=201", "method=POST"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log lacks %s\n%s", want, logs)
		}
	}
	for _, bad := range []string{"127.0.0.1", "Bearer", "Authorization", d.vaultID} {
		if strings.Contains(logs, bad) {
			t.Errorf("log contains %q", bad)
		}
	}
}
