// Package auth is the server side of the Ed25519 challenge–response login: nonces, sessions
// with hashed opaque tokens, rotating refresh tokens with reuse detection, and the
// signature checks for register, login and dangerous actions. Every signed message is built
// by core/protocol from the server's CONFIGURED origin, so a signature made for another
// server never verifies here.
//
// A nonce is issued without storing anything: its 32 bytes are 8 random bytes, the expiry
// time and an HMAC over the vault ID, the random bytes and the expiry, under a key that
// lives only in memory (a restart just voids the open challenges). A nonce is recorded as
// used only after a valid signature, so challenges and failed attempts never write to the
// store, and a nonce never works twice. Tokens are 32 random bytes; only their SHA-256 is
// stored and looked up. No error says which check failed.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/store"
)

var (
	// ErrUnauthorized: no valid session / login refused. Answer 401.
	ErrUnauthorized = errors.New("auth: unauthorized")
	// ErrForbidden: a valid session used on another vault, or a bad action signature. 403.
	ErrForbidden = errors.New("auth: forbidden")
	// ErrBadRegister: a malformed register request or a wrong register signature. Checked
	// before the invite is looked at, so it never reveals the invite's state. 400.
	ErrBadRegister = errors.New("auth: invalid register request")
	// ErrDeviceRevoked: a valid login of a device that was signed out of sync. Only said
	// after the signature checked out, so only a holder of the vault's login key learns it.
	ErrDeviceRevoked = errors.New("auth: device revoked")
)

// Config sets the origin and lifetimes.
type Config struct {
	Origin     string        // the server's configured, normalised public origin
	AccessTTL  time.Duration // default 15 min
	RefreshTTL time.Duration // default 30 days
}

// Service implements the login flows over a store.
type Service struct {
	st       store.Store
	cfg      Config
	now      func() time.Time
	nonce    time.Duration
	nonceKey []byte
}

// New returns a Service. now is the clock (time.Now in production).
func New(st store.Store, cfg Config, now func() time.Time) (*Service, error) {
	if !protocol.ValidOrigin(cfg.Origin) {
		return nil, protocol.ErrBadOrigin
	}
	if cfg.AccessTTL <= 0 || cfg.RefreshTTL <= cfg.AccessTTL {
		return nil, errors.New("auth: invalid token lifetimes")
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return &Service{st: st, cfg: cfg, now: now, nonce: protocol.NonceLifetimeSec * time.Second, nonceKey: key}, nil
}

// Hash is SHA-256 of a token, nonce or invite string.
func Hash(s string) store.Hash { return sha256.Sum256([]byte(s)) }

// VerifyRegister checks a register request without touching the store: shapes, the header
// (canonical, KDF params inside the limits, same vault ID) and the signature over the
// register message with the sent public key.
func (s *Service) VerifyRegister(req protocol.RegisterRequest) (protocol.Header, error) {
	if protocol.ValidateID(req.VaultID) != nil || !protocol.ValidPublicKey(req.PublicKey) {
		return protocol.Header{}, ErrBadRegister
	}
	h, err := protocol.ParseHeader(req.Header)
	if err != nil || h.VaultID != req.VaultID {
		return protocol.Header{}, ErrBadRegister
	}
	msg, err := protocol.RegisterMessage(s.cfg.Origin, req.VaultID, req.Header)
	if err != nil || !protocol.Verify(req.PublicKey, msg, req.Signature) {
		return protocol.Header{}, ErrBadRegister
	}
	return h, nil
}

// Challenge issues a nonce for vaultID. Unknown vaults get one too, made the same way, so
// the answer never reveals whether a vault exists. Nothing is stored.
func (s *Service) Challenge(vaultID string) (protocol.ChallengeResponse, error) {
	if protocol.ValidateID(vaultID) != nil {
		return protocol.ChallengeResponse{}, ErrUnauthorized
	}
	exp := s.now().Add(s.nonce).UTC().Truncate(time.Second)
	var b [32]byte
	if _, err := rand.Read(b[:8]); err != nil {
		return protocol.ChallengeResponse{}, err
	}
	binary.BigEndian.PutUint64(b[8:16], uint64(exp.Unix())) //nolint:gosec // G115: a time after 1970
	copy(b[16:], s.nonceMAC(vaultID, b[:16]))
	return protocol.ChallengeResponse{ExpiresAt: exp.Format(time.RFC3339), Nonce: base64.RawURLEncoding.EncodeToString(b[:])}, nil
}

func (s *Service) nonceMAC(vaultID string, head []byte) []byte {
	m := hmac.New(sha256.New, s.nonceKey)
	m.Write([]byte("vossken-nonce-v1|" + vaultID + "|"))
	m.Write(head)
	return m.Sum(nil)[:16]
}

// checkNonce reports whether nonce was issued here for vaultID and has not expired. It
// writes nothing; useNonce records it once the signature is known to be valid.
func (s *Service) checkNonce(vaultID, nonce string) (time.Time, bool) {
	if !protocol.ValidNonce(nonce) {
		return time.Time{}, false
	}
	b, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(b) != 32 || !hmac.Equal(b[16:], s.nonceMAC(vaultID, b[:16])) {
		return time.Time{}, false
	}
	exp := time.Unix(int64(binary.BigEndian.Uint64(b[8:16])), 0) //nolint:gosec // G115: covered by the MAC
	return exp, s.now().Before(exp)
}

// useNonce records a checked nonce as used; false means it was used before.
func (s *Service) useNonce(ctx context.Context, nonce string, exp time.Time) (bool, error) {
	return s.st.UseNonce(ctx, Hash(nonce), exp)
}

// Login checks a login and opens a session bound to the device ID, which the signature
// covers. A revoked device gets ErrDeviceRevoked.
func (s *Service) Login(ctx context.Context, req protocol.LoginRequest) (protocol.TokenResponse, error) {
	vaultID, deviceID := req.VaultID, req.DeviceID
	if protocol.ValidateID(vaultID) != nil || protocol.ValidateID(deviceID) != nil {
		return protocol.TokenResponse{}, ErrUnauthorized
	}
	exp, ok := s.checkNonce(vaultID, req.Nonce)
	if !ok {
		return protocol.TokenResponse{}, ErrUnauthorized
	}
	v, err := s.st.Vault(ctx, vaultID)
	if errors.Is(err, store.ErrNotFound) {
		return protocol.TokenResponse{}, ErrUnauthorized
	}
	if err != nil {
		return protocol.TokenResponse{}, err
	}
	msg, err := protocol.LoginMessage(s.cfg.Origin, vaultID, req.Nonce, deviceID)
	if err != nil || !protocol.Verify(v.PublicKey, msg, req.Signature) {
		return protocol.TokenResponse{}, ErrUnauthorized
	}
	if fresh, err := s.useNonce(ctx, req.Nonce, exp); err != nil {
		return protocol.TokenResponse{}, err
	} else if !fresh {
		return protocol.TokenResponse{}, ErrUnauthorized // replay
	}
	family := Hash(protocol.NewToken()) // random, never shown
	resp, access, refresh := s.newPair(vaultID, family)
	access.DeviceID, refresh.DeviceID = deviceID, deviceID
	err = s.st.LoginSessions(ctx, s.now(), access, refresh)
	switch {
	case errors.Is(err, store.ErrDeviceRevoked):
		return protocol.TokenResponse{}, ErrDeviceRevoked
	case errors.Is(err, store.ErrNotFound):
		return protocol.TokenResponse{}, ErrUnauthorized // deleted meanwhile
	case err != nil:
		return protocol.TokenResponse{}, err
	}
	return resp, nil
}

func (s *Service) newPair(vaultID string, family store.Hash) (protocol.TokenResponse, store.Session, store.Session) {
	at, rt := protocol.NewToken(), protocol.NewToken()
	now := s.now()
	access := store.Session{TokenHash: Hash(at), VaultID: vaultID, Kind: store.KindAccess, Family: family, ExpiresAt: now.Add(s.cfg.AccessTTL)}
	refresh := store.Session{TokenHash: Hash(rt), VaultID: vaultID, Kind: store.KindRefresh, Family: family, ExpiresAt: now.Add(s.cfg.RefreshTTL)}
	return protocol.TokenResponse{AccessToken: at, ExpiresIn: int64(s.cfg.AccessTTL / time.Second), RefreshToken: rt}, access, refresh
}

// Refresh rotates a refresh token. Reuse of an old one ends every session of the vault and
// is answered like any refused refresh.
func (s *Service) Refresh(ctx context.Context, req protocol.RefreshRequest) (protocol.TokenResponse, error) {
	if !protocol.ValidToken(req.RefreshToken) {
		return protocol.TokenResponse{}, ErrUnauthorized
	}
	resp, access, refresh := s.newPair("", store.Hash{}) // vault + family come from the old token
	err := s.st.RotateRefresh(ctx, Hash(req.RefreshToken), s.now(), access, refresh)
	switch {
	case errors.Is(err, store.ErrUnauthorized), errors.Is(err, store.ErrRefreshReuse):
		return protocol.TokenResponse{}, ErrUnauthorized
	case err != nil:
		return protocol.TokenResponse{}, err
	}
	return resp, nil
}

// Authenticate checks a bearer access token for vaultID: unknown / expired → 401, valid but
// for another vault → 403.
func (s *Service) Authenticate(ctx context.Context, token, vaultID string) (store.Session, error) {
	se, err := s.AuthenticateAny(ctx, token)
	if err != nil {
		return store.Session{}, err
	}
	if se.VaultID != vaultID {
		return store.Session{}, ErrForbidden
	}
	return se, nil
}

// AuthenticateAny checks an access token without a vault in the path (logout).
func (s *Service) AuthenticateAny(ctx context.Context, token string) (store.Session, error) {
	if !protocol.ValidToken(token) {
		return store.Session{}, ErrUnauthorized
	}
	se, err := s.st.Session(ctx, Hash(token), s.now())
	switch {
	case errors.Is(err, store.ErrUnauthorized):
		return store.Session{}, ErrUnauthorized
	case err != nil:
		return store.Session{}, err
	}
	if se.Kind != store.KindAccess {
		return store.Session{}, ErrUnauthorized
	}
	return se, nil
}

// Logout ends the session family (access + refresh) of se.
func (s *Service) Logout(ctx context.Context, se store.Session) error {
	return s.st.EndFamily(ctx, se.Family)
}

// VerifyPush checks a push's signature with the vault's CURRENT public key, so an
// access token alone can't write. Any failure → ErrForbidden.
func (s *Service) VerifyPush(v store.Vault, req protocol.PushRequest) error {
	msg, err := protocol.PushMessage(s.cfg.Origin, v.ID, req.SignedBody())
	if err != nil || !protocol.Verify(v.PublicKey, msg, req.Signature) {
		return ErrForbidden
	}
	return nil
}

// VerifyAction checks the fresh signature of a dangerous action with the vault's CURRENT
// public key: a nonce from a challenge for this vault, then the signature over the action
// message with the hash of signedBody (the canonical body without the signature), then the
// nonce is recorded as used. Any failure → ErrForbidden.
func (s *Service) VerifyAction(ctx context.Context, v store.Vault, nonce string, action protocol.Action, signedBody []byte, signature string) error {
	exp, ok := s.checkNonce(v.ID, nonce)
	if !ok {
		return ErrForbidden
	}
	msg, err := protocol.ActionMessage(s.cfg.Origin, v.ID, nonce, action, signedBody)
	if err != nil || !protocol.Verify(v.PublicKey, msg, signature) {
		return ErrForbidden
	}
	fresh, err := s.useNonce(ctx, nonce, exp)
	if err != nil {
		return err
	}
	if !fresh {
		return ErrForbidden // replay
	}
	return nil
}
