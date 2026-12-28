package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/invite"
	"github.com/devlancehq/vossken_server/policy"
	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
	"github.com/devlancehq/vossken_server/store/storetest"
)

const testOrigin = "https://vault.example.test:8443"

// clock is a settable time source shared by the server and the test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// syncBuffer collects log output from concurrent handlers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type env struct {
	t      testing.TB
	st     store.Store
	srv    *Server
	hs     *httptest.Server
	clock  *clock
	logs   *syncBuffer
	limits store.Limits
	// secrets collects every token, invite, nonce, vault ID and public key the test saw,
	// so the log check can look for all of them.
	secretsMu sync.Mutex
	secrets   []string
}

type envOpt func(*Options, *store.Limits, *policy.SignUp)

func withRates(ip, vault int) envOpt {
	return func(o *Options, _ *store.Limits, _ *policy.SignUp) { o.RatePerIP, o.RatePerVault = ip, vault }
}
func withLimits(l store.Limits) envOpt {
	return func(_ *Options, lim *store.Limits, _ *policy.SignUp) { *lim = l }
}
func withBody(n int64) envOpt {
	return func(o *Options, _ *store.Limits, _ *policy.SignUp) { o.MaxBodyBytes = n }
}
func withSignUp(s policy.SignUp) envOpt {
	return func(_ *Options, _ *store.Limits, p *policy.SignUp) { *p = s }
}

func newEnv(t testing.TB, opts ...envOpt) *env {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "vossken.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := &clock{t: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	logs := &syncBuffer{}
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	o := Options{
		Store: st, Secret: secret, MaxBodyBytes: 8 << 20, MaxPullBytes: 8 << 20,
		RatePerIP: 100_000, RatePerVault: 100_000,
		Logger: slog.New(slog.NewTextHandler(logs, nil)), Now: clk.Now,
	}
	limits := store.Limits{MaxRecords: 50_000, MaxRecordBytes: 256 << 10, MaxVaultBytes: 100 << 20}
	signUp := policy.SignUpInvite
	for _, f := range opts {
		f(&o, &limits, &signUp)
	}
	pol, err := policy.New(signUp, limits)
	if err != nil {
		t.Fatal(err)
	}
	au, err := auth.New(st, auth.Config{Origin: testOrigin, AccessTTL: 15 * time.Minute, RefreshTTL: 720 * time.Hour}, clk.Now)
	if err != nil {
		t.Fatal(err)
	}
	o.Auth, o.Policy = au, pol
	srv, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	e := &env{t: t, st: st, srv: srv, hs: hs, clock: clk, logs: logs, limits: limits}
	t.Cleanup(e.checkLogs)
	return e
}

func (e *env) remember(s ...string) {
	e.secretsMu.Lock()
	e.secrets = append(e.secrets, s...)
	e.secretsMu.Unlock()
}

// checkLogs: no log line may contain a token, invite, nonce, vault ID, public key or
// signature seen in the test.
func (e *env) checkLogs() {
	logs := e.logs.String()
	e.secretsMu.Lock()
	defer e.secretsMu.Unlock()
	for _, s := range e.secrets {
		if s != "" && bytes.Contains([]byte(logs), []byte(s)) {
			e.t.Errorf("log output contains a secret value (%d chars)", len(s))
		}
	}
}

type resp struct {
	status int
	body   []byte
	header http.Header
}

// doCT sends a raw body with the given content type.
func (e *env) doCT(method, path, ct string, body []byte) resp {
	e.t.Helper()
	req, err := http.NewRequest(method, e.hs.URL+path, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	req.Header.Set("Content-Type", ct)
	res, err := e.hs.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, b, res.Header}
}

// do sends a request. body is []byte (raw) or a value (canonical JSON) or nil.
func (e *env) do(method, path, token string, body any) resp {
	e.t.Helper()
	var r io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		r = bytes.NewReader(b)
	default:
		r = bytes.NewReader(protocol.Marshal(b))
	}
	req, err := http.NewRequest(method, e.hs.URL+path, r)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", protocol.ContentTypeJSON)
	}
	if token != "" {
		req.Header.Set("Authorization", protocol.AuthScheme+token)
	}
	res, err := e.hs.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	return resp{res.StatusCode, b, res.Header}
}

func (e *env) want(r resp, status int, code protocol.Code) {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("status %d, want %d (body %s)", r.status, status, r.body)
	}
	if code != "" {
		want := protocol.Marshal(protocol.NewError(code))
		if !bytes.Equal(r.body, want) {
			e.t.Fatalf("body %s, want %s", r.body, want)
		}
	}
}

func decode[T any](e *env, r resp) T {
	e.t.Helper()
	var v T
	if err := protocol.DecodeStrict(r.body, &v); err != nil {
		e.t.Fatalf("answer not canonical: %v (%s)", err, r.body)
	}
	return v
}

// newInvite creates an invite in the store and returns its token.
func (e *env) newInvite() string {
	e.t.Helper()
	c, err := invite.New(e.st, e.clock.Now).Create(context.Background(), 7*24*time.Hour, 1)
	if err != nil {
		e.t.Fatal(err)
	}
	e.remember(c[0].Token)
	return c[0].Token
}

// device is one client of a vault.
type device struct {
	id      string // device ID
	vaultID string
	header  string
	rev     uint64
	priv    ed25519.PrivateKey
	pub     string
	access  string
	refresh string
}

func newID() string {
	b := make([]byte, protocol.IDSize)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func headerFor(vaultID string, rev uint64, salt []byte) string {
	return protocol.EncodeHeader(protocol.Header{
		HeaderRev: rev, KDF: protocol.DefaultKDF(), Salt: protocol.EncodeBase64(salt), VaultID: vaultID,
		WrappedAccountKey: protocol.EncodeBase64(make([]byte, protocol.WrappedAccountKeySize)),
	})
}

func (e *env) newDevice() *device {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := newID()
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	d := &device{id: newID(), vaultID: id, header: headerFor(id, 1, salt), rev: 1, priv: priv, pub: protocol.EncodeBase64(pub)}
	e.remember(d.id, d.vaultID, d.pub)
	return d
}

func (e *env) registerReq(d *device, inviteToken string) protocol.RegisterRequest {
	msg, err := protocol.RegisterMessage(testOrigin, d.vaultID, d.header)
	if err != nil {
		e.t.Fatal(err)
	}
	return protocol.RegisterRequest{
		Header: d.header, InviteToken: inviteToken, PublicKey: d.pub,
		Signature: protocol.EncodeBase64(ed25519.Sign(d.priv, msg)), VaultID: d.vaultID,
	}
}

// registered returns a device of a new vault, logged in.
func (e *env) registered() *device {
	e.t.Helper()
	d := e.newDevice()
	e.want(e.do("POST", protocol.PathVaults, "", e.registerReq(d, e.newInvite())), 201, "")
	e.login(d)
	return d
}

func (e *env) nonce(vaultID string) string {
	e.t.Helper()
	r := e.do("POST", protocol.PathChallenge, "", protocol.ChallengeRequest{VaultID: vaultID})
	e.want(r, 200, "")
	c := decode[protocol.ChallengeResponse](e, r)
	e.remember(c.Nonce)
	return c.Nonce
}

func (e *env) loginReq(d *device, nonce, origin string) protocol.LoginRequest {
	msg, err := protocol.LoginMessage(origin, d.vaultID, nonce, d.id)
	if err != nil {
		e.t.Fatal(err)
	}
	sig := protocol.EncodeBase64(ed25519.Sign(d.priv, msg))
	e.remember(sig)
	return protocol.LoginRequest{DeviceID: d.id, Nonce: nonce, Signature: sig, VaultID: d.vaultID}
}

func (e *env) setTokens(d *device, r resp) {
	e.t.Helper()
	e.want(r, 200, "")
	tr := decode[protocol.TokenResponse](e, r)
	d.access, d.refresh = tr.AccessToken, tr.RefreshToken
	e.remember(tr.AccessToken, tr.RefreshToken)
}

func (e *env) login(d *device) {
	e.t.Helper()
	e.setTokens(d, e.do("POST", protocol.PathLogin, "", e.loginReq(d, e.nonce(d.vaultID), testOrigin)))
}

func vaultPath(p, id string) string {
	return string(bytes.Replace([]byte(p), []byte("{id}"), []byte(id), 1))
}

func (e *env) sign(d *device, nonce string, action protocol.Action, body []byte) string {
	msg, err := protocol.ActionMessage(testOrigin, d.vaultID, nonce, action, body)
	if err != nil {
		e.t.Fatal(err)
	}
	sig := protocol.EncodeBase64(ed25519.Sign(d.priv, msg))
	e.remember(sig)
	return sig
}

// changeHeaderReq builds a signed header change of d to rev with a new key pair.
func (e *env) changeHeaderReq(d *device, rev uint64) (protocol.ChangeHeaderRequest, ed25519.PrivateKey) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	req := protocol.ChangeHeaderRequest{
		Header: headerFor(d.vaultID, rev, salt), Nonce: e.nonce(d.vaultID), PublicKey: protocol.EncodeBase64(pub),
	}
	e.remember(req.PublicKey)
	req.Signature = e.sign(d, req.Nonce, protocol.ActionChangeHeader, req.SignedBody())
	return req, priv
}

func (e *env) push(d *device, recs ...protocol.Record) resp {
	return e.do("POST", vaultPath(protocol.PathItems, d.vaultID), d.access, e.pushReq(d, recs...))
}

// pushReq builds a push signed with d's login key.
func (e *env) pushReq(d *device, recs ...protocol.Record) protocol.PushRequest {
	req := protocol.PushRequest{Records: recs}
	msg, err := protocol.PushMessage(testOrigin, d.vaultID, req.SignedBody())
	if err == nil {
		req.Signature = protocol.EncodeBase64(ed25519.Sign(d.priv, msg))
	}
	return req
}

func (e *env) pull(d *device, since int64) protocol.PullResponse {
	e.t.Helper()
	r := e.do("GET", vaultPath(protocol.PathItems, d.vaultID)+"?since="+itoa(since), d.access, nil)
	e.want(r, 200, "")
	return decode[protocol.PullResponse](e, r)
}

func itoa(n int64) string { return string(protocol.Marshal(n)) }

var rec = storetest.Rec
