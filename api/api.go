// Package api is the HTTP layer of the server: routing, strict canonical
// bodies with size limits, bearer-token checks, rate limits, minimal logs and panic recovery.
// It holds no storage code; everything persistent goes through store.Store.
//
// Privacy: log lines carry only time, method, ROUTE TEMPLATE (never the vault
// ID), status and duration — never headers, tokens, invites, bodies, public keys, vault IDs,
// IPs or error texts. IP addresses exist only in the rate limiter's memory.
package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/policy"
	"github.com/devlancehq/vossken_server/store"
)

// Options configures a Server.
type Options struct {
	Store        store.Store
	Auth         *auth.Service
	Policy       policy.Policy
	Secret       []byte // server secret (fake prelogin answers), 32 bytes
	MaxBodyBytes int64  // push body
	MaxPullBytes int64  // record bytes per pull page
	RatePerIP    int    // failed attempts per minute per IP address
	RatePerVault int    // failed logins and actions per minute per vault
	Logger       *slog.Logger
	Now          func() time.Time
}

// smallBodyBytes limits every body except push (the largest, a change-header, is < 1 KiB).
const smallBodyBytes = 16 << 10

// Server serves the API.
type Server struct {
	o      Options
	mux    *http.ServeMux
	ipRate *limiter
	vRate  *limiter
}

// New returns a Server.
func New(o Options) (*Server, error) {
	if o.Store == nil || o.Auth == nil || o.Policy == nil || o.Logger == nil || o.Now == nil {
		return nil, errors.New("api: missing option")
	}
	if len(o.Secret) != 32 || o.MaxBodyBytes < 1 || o.MaxPullBytes < 1 || o.RatePerIP < 1 || o.RatePerVault < 1 {
		return nil, errors.New("api: invalid option")
	}
	s := &Server{
		o:      o,
		mux:    http.NewServeMux(),
		ipRate: newLimiter(o.RatePerIP, o.Now),
		vRate:  newLimiter(o.RatePerVault, o.Now),
	}
	m := s.mux
	m.HandleFunc("GET "+protocol.PathInfo, s.info)
	m.HandleFunc("GET "+protocol.PathHealth, s.health)
	m.HandleFunc("POST "+protocol.PathVaults, s.register)
	m.HandleFunc("GET "+protocol.PathPrelogin, s.prelogin)
	m.HandleFunc("POST "+protocol.PathChallenge, s.challenge)
	m.HandleFunc("POST "+protocol.PathLogin, s.login)
	m.HandleFunc("POST "+protocol.PathRefresh, s.refresh)
	m.HandleFunc("POST "+protocol.PathLogout, s.logout)
	m.HandleFunc("GET "+protocol.PathVault, s.authed(s.getVault))
	m.HandleFunc("DELETE "+protocol.PathVault, s.authed(s.deleteVault))
	m.HandleFunc("PUT "+protocol.PathHeader, s.authed(s.putHeader))
	m.HandleFunc("GET "+protocol.PathItems, s.authed(s.pull))
	m.HandleFunc("POST "+protocol.PathItems, s.authed(s.push))
	m.HandleFunc("GET "+protocol.PathDevices, s.authed(s.devices))
	m.HandleFunc("POST "+protocol.PathDeviceRevoke, s.authed(s.revokeDevice))
	return s, nil
}

// Handler returns the full handler: recover → log → route.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := s.o.Now()
		rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		route := "-"
		defer func() {
			if v := recover(); v != nil {
				_ = v // never logged: a panic value could hold secrets
				if !rw.wrote {
					writeError(rw, protocol.CodeInternal)
				}
				s.o.Logger.Error("panic recovered", "route", route)
			}
			s.o.Logger.Info("request", "method", logMethod(r.Method), "route", route,
				"status", rw.status, "ms", s.o.Now().Sub(start).Milliseconds())
		}()

		// No redirects, no path cleaning: anything not exactly a route is 404.
		if r.URL.RawPath != "" || r.URL.Path != path.Clean(r.URL.Path) || r.URL.Path == "" {
			writeError(rw, protocol.CodeNotFound)
			return
		}
		// mux.Handler only reports the match (for the log and the 404); mux.ServeHTTP routes
		// again and sets the path values.
		_, pattern := s.mux.Handler(r)
		if pattern == "" {
			writeError(rw, protocol.CodeNotFound) // also wrong methods: one fixed answer
			return
		}
		route = pattern
		s.mux.ServeHTTP(rw, r)
	})
}

// ---------------------------------------------------------------------------
// Responses

type statusWriter struct {
	http.ResponseWriter
	status int
	wrote  bool
}

func (w *statusWriter) WriteHeader(code int) {
	if !w.wrote {
		w.status, w.wrote = code, true
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

func logMethod(m string) string {
	switch m {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodHead, http.MethodOptions:
		return m
	}
	return "OTHER" // never log an attacker's string
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b := protocol.Marshal(v)
	h := w.Header()
	h.Set("Content-Type", protocol.ContentTypeJSON)
	h.Set("Content-Length", strconv.Itoa(len(b)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeError(w http.ResponseWriter, c protocol.Code) {
	writeJSON(w, c.Status(), protocol.NewError(c))
}

func writeRateLimited(w http.ResponseWriter, wait time.Duration) {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeError(w, protocol.CodeTooManyRequests)
}

func noContent(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// internal answers 500 for an unexpected error. The error text is never logged or sent
// (storage errors could quote data).
func internal(w http.ResponseWriter, _ error) { writeError(w, protocol.CodeInternal) }

// ---------------------------------------------------------------------------
// Requests

var errTooLarge = errors.New("api: body too large")

// readBody reads a JSON body of at most limit bytes and decodes it strictly
// (protocol.DecodeStrict: only the exact canonical encoding of v is accepted).
func readBody(w http.ResponseWriter, r *http.Request, limit int64, v any) error {
	if r.Header.Get("Content-Type") != protocol.ContentTypeJSON {
		return errors.New("api: content type")
	}
	if r.ContentLength > limit {
		return errTooLarge
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			return errTooLarge
		}
		return err
	}
	return protocol.DecodeStrict(b, v)
}

// readSmall reads a small body; any failure is a 400.
func readSmall(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := readBody(w, r, smallBodyBytes, v); err != nil {
		writeError(w, protocol.CodeBadRequest)
		return false
	}
	return true
}

// clientIP is the TCP peer address (the server terminates TLS itself; proxies are TCP
// passthrough only, so no forwarded headers are trusted).
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// fail answers a failed attempt with c, or with 429 once this IP address (and the vault, if
// vaultID is set) has failed too often in this group. Only failures count and a correct
// request is always served, so nobody can lock others out by failing on purpose, even when
// many clients share one address behind a proxy. Guessing gains nothing either way: login
// keys, tokens and invites are 256-bit random values.
func (s *Server) fail(w http.ResponseWriter, r *http.Request, group, vaultID string, c protocol.Code) {
	okIP, wait := s.ipRate.allow(group + "|ip|" + clientIP(r))
	okVault := true
	if vaultID != "" {
		var w2 time.Duration
		if okVault, w2 = s.vRate.allow(group + "|vault|" + vaultID); w2 > wait {
			wait = w2
		}
	}
	if okIP && okVault {
		writeError(w, c)
		return
	}
	writeRateLimited(w, wait)
}

func bearer(r *http.Request) (string, bool) {
	h := r.Header.Values("Authorization")
	if len(h) != 1 {
		return "", false
	}
	return strings.CutPrefix(h[0], protocol.AuthScheme)
}

type authedHandler func(w http.ResponseWriter, r *http.Request, v store.Vault, se store.Session)

// authed checks the bearer token for the vault in the path: unknown / expired → 401, a token
// of another vault → 403.
func (s *Server) authed(h authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if protocol.ValidateID(id) != nil {
			writeError(w, protocol.CodeBadRequest)
			return
		}
		tok, ok := bearer(r)
		if !ok {
			s.fail(w, r, "token", "", protocol.CodeUnauthorized)
			return
		}
		se, err := s.o.Auth.Authenticate(r.Context(), tok, id)
		switch {
		case errors.Is(err, auth.ErrUnauthorized):
			s.fail(w, r, "token", "", protocol.CodeUnauthorized)
			return
		case errors.Is(err, auth.ErrForbidden):
			s.fail(w, r, "token", "", protocol.CodeForbidden)
			return
		case err != nil:
			internal(w, err)
			return
		}
		v, err := s.o.Store.Vault(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, protocol.CodeUnauthorized) // sessions die with their vault
			return
		}
		if err != nil {
			internal(w, err)
			return
		}
		h(w, r, v, se)
	}
}

// ---------------------------------------------------------------------------
// Public endpoints

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, protocol.InfoResponse{API: protocol.APIVersion, MinClientAPI: protocol.MinClientAPI})
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, "ok")
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	if !s.o.Policy.CanRegister() {
		writeError(w, protocol.CodeSignUpNotAllowed)
		return
	}
	var req protocol.RegisterRequest
	if !readSmall(w, r, &req) {
		return
	}
	// Shape and signature first, without the store: a bad request never reveals anything
	// about the invite.
	h, err := s.o.Auth.VerifyRegister(req)
	if err != nil {
		s.fail(w, r, "register", "", protocol.CodeBadRequest)
		return
	}
	if !protocol.ValidToken(req.InviteToken) {
		s.fail(w, r, "register", "", protocol.CodeSignUpNotAllowed)
		return
	}
	nv := store.NewVault{ID: req.VaultID, Header: req.Header, HeaderRev: h.HeaderRev, PublicKey: req.PublicKey}
	err = s.o.Store.CreateVault(r.Context(), nv, auth.Hash(req.InviteToken), s.o.Now())
	switch {
	case errors.Is(err, store.ErrInviteInvalid):
		s.fail(w, r, "register", "", protocol.CodeSignUpNotAllowed) // wrong, used, expired, revoked: one answer
	case errors.Is(err, store.ErrVaultExists):
		s.fail(w, r, "register", "", protocol.CodeConflict)
	case err != nil:
		internal(w, err)
	default:
		writeJSON(w, http.StatusCreated, protocol.RegisterResponse{})
	}
}

// prelogin answers {kdf, salt}. For an unknown vault ID it answers with fake values that
// look like a real vault's: the default KDF params and salt = HMAC-SHA256(serverSecret,
// vaultId)[:16], stable per ID across restarts, so vault IDs can't be probed. Both paths do
// the same work (one lookup, one HMAC).
func (s *Server) prelogin(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if protocol.ValidateID(id) != nil {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	resp := s.fakePrelogin(id)
	v, err := s.o.Store.Vault(r.Context(), id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// keep the fake answer
	case err != nil:
		internal(w, err)
		return
	default:
		h, err := protocol.ParseHeader(v.Header)
		if err != nil {
			internal(w, err)
			return
		}
		resp = protocol.PreloginResponse{KDF: h.KDF, Salt: h.Salt}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) fakePrelogin(vaultID string) protocol.PreloginResponse {
	m := hmac.New(sha256.New, s.o.Secret)
	m.Write([]byte(vaultID))
	salt := m.Sum(nil)[:protocol.DefaultKDFSaltSize]
	return protocol.PreloginResponse{KDF: protocol.DefaultKDF(), Salt: protocol.EncodeBase64(salt)}
}

// challenge is not rate limited: it stores nothing and costs one HMAC.
func (s *Server) challenge(w http.ResponseWriter, r *http.Request) {
	var req protocol.ChallengeRequest
	if !readSmall(w, r, &req) {
		return
	}
	if protocol.ValidateID(req.VaultID) != nil {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	resp, err := s.o.Auth.Challenge(req.VaultID)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req protocol.LoginRequest
	if !readSmall(w, r, &req) {
		return
	}
	resp, err := s.o.Auth.Login(r.Context(), req)
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		vaultID := ""
		if protocol.ValidateID(req.VaultID) == nil {
			vaultID = req.VaultID
		}
		s.fail(w, r, "login", vaultID, protocol.CodeUnauthorized)
	case errors.Is(err, auth.ErrDeviceRevoked):
		writeError(w, protocol.CodeDeviceRevoked)
	case err != nil:
		internal(w, err)
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var req protocol.RefreshRequest
	if !readSmall(w, r, &req) {
		return
	}
	resp, err := s.o.Auth.Refresh(r.Context(), req)
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		s.fail(w, r, "refresh", "", protocol.CodeUnauthorized)
	case err != nil:
		internal(w, err)
	default:
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	tok, ok := bearer(r)
	if !ok {
		s.fail(w, r, "token", "", protocol.CodeUnauthorized)
		return
	}
	se, err := s.o.Auth.AuthenticateAny(r.Context(), tok)
	switch {
	case errors.Is(err, auth.ErrUnauthorized):
		s.fail(w, r, "token", "", protocol.CodeUnauthorized)
		return
	case err != nil:
		internal(w, err)
		return
	}
	if err := s.o.Auth.Logout(r.Context(), se); err != nil {
		internal(w, err)
		return
	}
	noContent(w)
}

// ---------------------------------------------------------------------------
// Vault endpoints (access token)

func (s *Server) getVault(w http.ResponseWriter, _ *http.Request, v store.Vault, _ store.Session) {
	writeJSON(w, http.StatusOK, protocol.VaultResponse{Header: v.Header, Seq: v.Seq})
}

// putHeader: password change. New header (rev = current + 1, same vault) + new public key,
// with a fresh action signature by the CURRENT key. On success every session ends.
func (s *Server) putHeader(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	var req protocol.ChangeHeaderRequest
	if !readSmall(w, r, &req) {
		return
	}
	h, err := protocol.ParseHeader(req.Header)
	if err != nil || h.VaultID != v.ID || !protocol.ValidPublicKey(req.PublicKey) {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	if err := s.o.Auth.VerifyAction(r.Context(), v, req.Nonce, protocol.ActionChangeHeader, req.SignedBody(), req.Signature); err != nil {
		s.actionError(w, r, v.ID, err)
		return
	}
	err = s.o.Store.ChangeHeader(r.Context(), v.ID, req.Header, h.HeaderRev, req.PublicKey)
	switch {
	case errors.Is(err, store.ErrConflict):
		writeError(w, protocol.CodeConflict) // rev is not current + 1
	case err != nil:
		internal(w, err)
	default:
		noContent(w)
	}
}

func (s *Server) deleteVault(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	var req protocol.DeleteVaultRequest
	if !readSmall(w, r, &req) {
		return
	}
	if err := s.o.Auth.VerifyAction(r.Context(), v, req.Nonce, protocol.ActionDeleteVault, req.SignedBody(), req.Signature); err != nil {
		s.actionError(w, r, v.ID, err)
		return
	}
	if err := s.o.Store.DeleteVault(r.Context(), v.ID); err != nil {
		internal(w, err)
		return
	}
	noContent(w)
}

// devices lists the vault's device rows: IDs and days only, never names.
func (s *Server) devices(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	ds, err := s.o.Store.Devices(r.Context(), v.ID)
	if err != nil {
		internal(w, err)
		return
	}
	out := protocol.DevicesResponse{Devices: make([]protocol.Device, 0, len(ds))}
	for _, d := range ds {
		out.Devices = append(out.Devices, protocol.Device{CreatedDay: d.CreatedDay, DeviceID: d.ID, LastSeenDay: d.LastSeenDay, Revoked: d.Revoked})
	}
	writeJSON(w, http.StatusOK, out)
}

// revokeDevice signs one device out of sync: a fresh action signature with the vault's
// current key; the body's deviceId must equal the path's. It may be the caller's own (its
// vault is being deleted there). Its sessions end; its later logins get DEVICE_REVOKED. Nothing
// else (records, other devices) changes.
func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	target := r.PathValue("device")
	var req protocol.RevokeDeviceRequest
	if !readSmall(w, r, &req) {
		return
	}
	if protocol.ValidateID(target) != nil || req.DeviceID != target {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	if err := s.o.Auth.VerifyAction(r.Context(), v, req.Nonce, protocol.ActionRevokeDevice, req.SignedBody(), req.Signature); err != nil {
		s.actionError(w, r, v.ID, err)
		return
	}
	err := s.o.Store.RevokeDevice(r.Context(), v.ID, target, s.o.Now())
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, protocol.CodeNotFound)
	case err != nil:
		internal(w, err)
	default:
		noContent(w)
	}
}

func (s *Server) actionError(w http.ResponseWriter, r *http.Request, vaultID string, err error) {
	if errors.Is(err, auth.ErrForbidden) {
		s.fail(w, r, "action", vaultID, protocol.CodeForbidden)
		return
	}
	internal(w, err)
}

// pullQuery parses ?since=N[&limit=M] strictly: only these keys, once each, canonical
// decimal numbers.
func pullQuery(r *http.Request) (since int64, limit int, ok bool) {
	q := r.URL.Query()
	for k, v := range q {
		if (k != protocol.QuerySince && k != protocol.QueryLimit) || len(v) != 1 {
			return 0, 0, false
		}
	}
	sv, has := q[protocol.QuerySince]
	if !has {
		return 0, 0, false
	}
	n, err := strconv.ParseInt(sv[0], 10, 64)
	if err != nil || n < 0 || strconv.FormatInt(n, 10) != sv[0] {
		return 0, 0, false
	}
	limit = protocol.MaxPullLimit
	if lv, has := q[protocol.QueryLimit]; has {
		m, err := strconv.Atoi(lv[0])
		if err != nil || m < 1 || m > protocol.MaxPullLimit || strconv.Itoa(m) != lv[0] {
			return 0, 0, false
		}
		limit = m
	}
	return n, limit, true
}

func (s *Server) pull(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	since, limit, ok := pullQuery(r)
	if !ok {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	rows, seq, more, err := s.o.Store.Pull(r.Context(), v.ID, since, limit, s.o.MaxPullBytes)
	if err != nil {
		internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.PullResponse{More: more, Records: rows, Seq: seq})
}

func (s *Server) push(w http.ResponseWriter, r *http.Request, v store.Vault, _ store.Session) {
	var req protocol.PushRequest
	if err := readBody(w, r, s.o.MaxBodyBytes, &req); err != nil {
		if errors.Is(err, errTooLarge) {
			writeError(w, protocol.CodeQuotaExceeded)
			return
		}
		writeError(w, protocol.CodeBadRequest)
		return
	}
	sizes, err := req.Validate()
	if err != nil {
		writeError(w, protocol.CodeBadRequest)
		return
	}
	if err := s.o.Auth.VerifyPush(v, req); err != nil {
		s.actionError(w, r, v.ID, err)
		return
	}
	res, err := s.o.Store.Push(r.Context(), v.ID, req.Records, sizes, s.o.Policy.Limits(v.ID))
	switch {
	case errors.Is(err, store.ErrQuota):
		writeError(w, protocol.CodeQuotaExceeded)
	case err != nil:
		internal(w, err)
	default:
		writeJSON(w, http.StatusOK, protocol.PushResponse{Accepted: res.Accepted, Conflicts: res.Conflicts, Seq: res.Seq})
	}
}

// Cleanup deletes expired nonces, sessions and unused invites every interval until ctx ends.
func (s *Server) Cleanup(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.o.Store.DeleteExpired(ctx, s.o.Now()); err != nil {
				s.o.Logger.Error("cleanup failed")
			}
		}
	}
}
