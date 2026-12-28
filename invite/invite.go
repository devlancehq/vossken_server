// Package invite creates, lists and revokes the single-use invites that a new vault needs.
// An invite token is 32 random bytes (base64url); only its SHA-256 is stored. The token is
// shown once, in the setup link that `invite create` prints; `invite ls` shows only a
// short public ID and dates.
//
// Consuming an invite happens inside the store's register transaction (store.CreateVault),
// so one invite can never create two vaults.
package invite

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/store"
)

// Limits for `invite create`.
const (
	MinTTL   = time.Hour
	MaxTTL   = 365 * 24 * time.Hour
	MaxCount = 100
)

// ErrBadRequest: ttl or count outside the limits, or a malformed ID.
var ErrBadRequest = errors.New("invite: invalid request")

// Created is a new invite. Token is shown to the operator once and never stored.
type Created struct {
	ID        string
	Token     string
	ExpiresAt time.Time
}

// Service manages invites.
type Service struct {
	st  store.Store
	now func() time.Time
}

// New returns a Service.
func New(st store.Store, now func() time.Time) *Service { return &Service{st: st, now: now} }

// Create makes count invites valid for ttl.
func (s *Service) Create(ctx context.Context, ttl time.Duration, count int) ([]Created, error) {
	if ttl < MinTTL || ttl > MaxTTL || count < 1 || count > MaxCount {
		return nil, ErrBadRequest
	}
	now := s.now().UTC().Truncate(time.Second)
	out := make([]Created, 0, count)
	for range count {
		tok := protocol.NewToken()
		inv := store.Invite{ID: newID(), TokenHash: auth.Hash(tok), CreatedAt: now, ExpiresAt: now.Add(ttl)}
		if err := s.st.CreateInvite(ctx, inv); err != nil {
			return nil, err
		}
		out = append(out, Created{ID: inv.ID, Token: tok, ExpiresAt: inv.ExpiresAt})
	}
	return out, nil
}

// newID is a short public ID (6 random bytes, 12 hex characters) for list / revoke. It is not
// a secret and says nothing about the token.
func newID() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic("invite: crypto/rand failed")
	}
	return hex.EncodeToString(b)
}

// ValidID reports whether s looks like an invite ID.
func ValidID(s string) bool {
	return len(s) == 12 && lowerHex(s)
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// List returns every invite (never the tokens).
func (s *Service) List(ctx context.Context) ([]store.Invite, error) { return s.st.Invites(ctx) }

// Revoke deletes an unused invite.
func (s *Service) Revoke(ctx context.Context, id string) error {
	if !ValidID(id) {
		return ErrBadRequest
	}
	return s.st.RevokeInvite(ctx, id)
}

// FirstTTL is the lifetime of the first-start invite: 24 h, not the 7-day default, because
// its link stays readable in the container log. Fixed, not configurable.
const FirstTTL = 24 * time.Hour

// EnsureFirst creates one invite (valid FirstTTL) when the server has no vaults and no
// usable invite — the first start — so the operator can set up their own vault. created is
// false when nothing was needed.
func (s *Service) EnsureFirst(ctx context.Context) (inv Created, created bool, err error) {
	vaults, err := s.st.CountVaults(ctx)
	if err != nil {
		return Created{}, false, err
	}
	usable, err := s.st.CountUsableInvites(ctx, s.now())
	if err != nil {
		return Created{}, false, err
	}
	if vaults > 0 || usable > 0 {
		return Created{}, false, nil
	}
	c, err := s.Create(ctx, FirstTTL, 1)
	if err != nil {
		return Created{}, false, err
	}
	return c[0], true, nil
}
