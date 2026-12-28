package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
	"github.com/devlancehq/vossken_server/store/storetest"
)

// The HTTP-level attack tests live in package api; these cover the service's own rules.

func TestNewRefusesBadConfig(t *testing.T) {
	ok := Config{Origin: "https://vault.example.de", AccessTTL: time.Minute, RefreshTTL: time.Hour}
	if _, err := New(nil, ok, time.Now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []Config{
		{Origin: "http://vault.example.de", AccessTTL: time.Minute, RefreshTTL: time.Hour},
		{Origin: "https://Vault.example.de", AccessTTL: time.Minute, RefreshTTL: time.Hour},
		{Origin: ok.Origin, AccessTTL: 0, RefreshTTL: time.Hour},
		{Origin: ok.Origin, AccessTTL: time.Hour, RefreshTTL: time.Hour},
	} {
		if _, err := New(nil, c, time.Now); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestHash(t *testing.T) {
	if Hash("abc") != sha256.Sum256([]byte("abc")) {
		t.Fatal("hash")
	}
}

func TestVerifyActionUsesConfiguredOrigin(t *testing.T) {
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	origin := "https://vault.example.de"
	s, _ := New(st, Config{Origin: origin, AccessTTL: time.Minute, RefreshTTL: time.Hour}, func() time.Time { return now })
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := "0123456789abcdef0123456789abcdef"
	ctx := context.Background()
	_ = st.CreateInvite(ctx, store.Invite{ID: "i", TokenHash: Hash("t"), CreatedAt: now, ExpiresAt: now.Add(time.Hour)})
	if err := st.CreateVault(ctx, store.NewVault{ID: id, Header: storetest.Header(id, 1), HeaderRev: 1, PublicKey: protocol.EncodeBase64(pub)}, Hash("t"), now); err != nil {
		t.Fatal(err)
	}
	v, _ := st.Vault(ctx, id)
	body := protocol.DeleteVaultRequest{}.SignedBody()
	try := func(signOrigin string) error {
		c, err := s.Challenge(id)
		if err != nil {
			t.Fatal(err)
		}
		msg, _ := protocol.ActionMessage(signOrigin, id, c.Nonce, protocol.ActionDeleteVault, body)
		return s.VerifyAction(ctx, v, c.Nonce, protocol.ActionDeleteVault, body, protocol.EncodeBase64(ed25519.Sign(priv, msg)))
	}
	if err := try("https://other.example.de"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("other origin: %v", err)
	}
	if err := try(origin); err != nil {
		t.Fatalf("own origin: %v", err)
	}
}
