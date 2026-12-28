package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/devlancehq/vossken_server/store"
	"github.com/devlancehq/vossken_server/store/storetest"
)

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	s, err := Open(context.Background(), filepath.Join(t.TempDir(), "vossken.db"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestConformance(t *testing.T) { storetest.Run(t, newTestStore) }

func TestFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "vossken.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Write something so the WAL exists.
	if err := s.CreateInvite(context.Background(), store.Invite{ID: "x"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, path + "-wal", path + "-shm"} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %o", filepath.Base(p), fi.Mode().Perm())
		}
	}
	bk := filepath.Join(dir, "backup.db")
	if err := s.Backup(context.Background(), bk); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(bk); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode %o", fi.Mode().Perm())
	}
	if err := s.Backup(context.Background(), bk); err == nil {
		t.Error("backup overwrote an existing file")
	}
	// The backup is a valid database of the same version.
	b, err := Open(context.Background(), bk)
	if err != nil {
		t.Fatal(err)
	}
	invs, _ := b.Invites(context.Background())
	_ = b.Close()
	if len(invs) != 1 {
		t.Fatalf("backup has %d invites", len(invs))
	}
}

func TestNewerDatabaseRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vossken.db")
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	if _, err := Open(context.Background(), path); !errors.Is(err, store.ErrNewerDatabase) {
		t.Fatalf("newer database opened: %v", err)
	}
}

func TestMigrationKeepsACopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vossken.db")
	// Simulate a database at version 1 of a future list with 2 steps: run v1, then add a
	// fake step 2 and reopen.
	s, err := Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	orig := migrations
	t.Cleanup(func() { migrations = orig })
	migrations = append(append([]string{}, orig...), `CREATE TABLE extra (x INTEGER) STRICT;`)
	s, err = Open(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	var v int
	_ = s.db.QueryRow("PRAGMA user_version").Scan(&v)
	_ = s.Close()
	if v != len(orig)+1 {
		t.Fatalf("user_version = %d", v)
	}
	if _, err := os.Stat(path + fmt.Sprintf(".pre-v%d", len(orig)+1)); err != nil {
		t.Fatalf("no copy before migrating: %v", err)
	}
	// A failing step leaves the database at the old version (one transaction per step).
	migrations = append(migrations, `CREATE TABLE extra2 (x INTEGER) STRICT; THIS IS NOT SQL;`)
	_ = os.Remove(path + fmt.Sprintf(".pre-v%d", len(orig)+2))
	if _, err := Open(context.Background(), path); err == nil {
		t.Fatal("broken migration succeeded")
	}
	db, _ := sql.Open("sqlite", "file:"+path)
	defer db.Close()
	_ = db.QueryRow("PRAGMA user_version").Scan(&v)
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE name = 'extra2'").Scan(&n)
	if v != len(orig)+1 || n != 0 {
		t.Fatalf("half-applied migration: version %d, extra2 tables %d", v, n)
	}
}

func TestOpenRefusesBadPath(t *testing.T) {
	for _, p := range []string{"", "a?b", "a#b"} {
		if _, err := Open(context.Background(), p); err == nil {
			t.Errorf("Open(%q) succeeded", p)
		}
	}
}
