package invite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/auth"
	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/sqlite"
	"github.com/devlancehq/vossken_server/store/storetest"
)

func newService(t *testing.T) (*Service, store.Store, *time.Time) {
	st, err := sqlite.Open(context.Background(), filepath.Join(t.TempDir(), "db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	return New(st, func() time.Time { return now }), st, &now
}

func TestCreateListRevoke(t *testing.T) {
	s, st, _ := newService(t)
	ctx := context.Background()
	created, err := s.Create(ctx, 7*24*time.Hour, 3)
	if err != nil || len(created) != 3 {
		t.Fatal(err)
	}
	for _, c := range created {
		if !protocol.ValidToken(c.Token) || !ValidID(c.ID) {
			t.Fatalf("invite %s", c.ID)
		}
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 3 {
		t.Fatal(err)
	}
	for _, inv := range list {
		// Only the hash is stored.
		if inv.TokenHash != auth.Hash(created[0].Token) && inv.TokenHash != auth.Hash(created[1].Token) && inv.TokenHash != auth.Hash(created[2].Token) {
			t.Fatal("unknown hash")
		}
	}
	if err := s.Revoke(ctx, created[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, created[0].ID); err == nil {
		t.Fatal("revoked twice")
	}
	if err := s.Revoke(ctx, "NOT-AN-ID"); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("bad id: %v", err)
	}
	// A used invite can't be revoked (it is history).
	v := store.NewVault{ID: "0123456789abcdef0123456789abcdef", Header: storetest.Header("0123456789abcdef0123456789abcdef", 1), HeaderRev: 1, PublicKey: "pk"}
	if err := st.CreateVault(ctx, v, auth.Hash(created[1].Token), time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if err := s.Revoke(ctx, created[1].ID); err == nil {
		t.Fatal("used invite revoked")
	}
}

func TestCreateLimits(t *testing.T) {
	s, _, _ := newService(t)
	ctx := context.Background()
	for _, c := range []struct {
		ttl   time.Duration
		count int
	}{{time.Minute, 1}, {MaxTTL + time.Hour, 1}, {time.Hour, 0}, {time.Hour, MaxCount + 1}} {
		if _, err := s.Create(ctx, c.ttl, c.count); !errors.Is(err, ErrBadRequest) {
			t.Errorf("%v %d: %v", c.ttl, c.count, err)
		}
	}
}

func TestEnsureFirst(t *testing.T) {
	s, st, now := newService(t)
	ctx := context.Background()
	first, created, err := s.EnsureFirst(ctx)
	if err != nil || !created {
		t.Fatal("no first invite", err)
	}
	// 24 h, not the 7-day default: it stays readable in docker logs.
	if !first.ExpiresAt.Equal(now.Add(24 * time.Hour)) {
		t.Fatalf("first invite expires %v", first.ExpiresAt)
	}
	// A restart with the invite still unused prints nothing new.
	if _, created, _ := s.EnsureFirst(ctx); created {
		t.Fatal("second first invite")
	}
	// Still valid just before 24 h, expired after: a new one.
	*now = now.Add(24*time.Hour - time.Second)
	if _, created, _ := s.EnsureFirst(ctx); created {
		t.Fatal("new invite before the first expired")
	}
	*now = now.Add(time.Second)
	if _, created, _ := s.EnsureFirst(ctx); !created {
		t.Fatal("no new invite after expiry")
	}
	*now = now.Add(-24 * time.Hour)
	// Once a vault exists → never again.
	id := "0123456789abcdef0123456789abcdef"
	if err := st.CreateVault(ctx, store.NewVault{ID: id, Header: storetest.Header(id, 1), HeaderRev: 1, PublicKey: "pk"}, auth.Hash(first.Token), *now); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(30 * 24 * time.Hour)
	if _, created, _ := s.EnsureFirst(ctx); created {
		t.Fatal("first invite although a vault exists")
	}
}
