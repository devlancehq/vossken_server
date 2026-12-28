// Package sqlite is the default store: one SQLite file through modernc.org/sqlite (pure Go,
// CGO_ENABLED=0), so the server is one static binary with its database inside.
//
// Settings: WAL, synchronous=FULL, secure_delete=ON (deleted vault data is
// overwritten in the file — best effort, and never in the operator's OS backups /
// snapshots), foreign_keys=ON, busy_timeout, STRICT tables, one connection (one writer).
// They are verified after opening; any mismatch refuses to start. The file is created 0600.
package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
	"github.com/devlancehq/vossken_server/store"

	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

// Store is the SQLite store.
type Store struct {
	db *sql.DB
}

var _ store.Store = (*Store)(nil)

// Open opens (or creates) the database at path and migrates it. path must be a plain file
// path (no '?' or '#').
func Open(ctx context.Context, path string) (*Store, error) {
	if path == "" || strings.ContainsAny(path, "?#") {
		return nil, errors.New("sqlite: invalid database path")
	}
	existed := true
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		existed = false
		// Create the file ourselves: SQLite would create it 0644 minus umask. The -wal /
		// -shm files take the database file's mode.
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("sqlite: create database: %w", err)
		}
		_ = f.Close()
	} else if err != nil {
		return nil, fmt.Errorf("sqlite: %w", err)
	}

	q := url.Values{}
	for _, p := range []string{"busy_timeout(10000)", "journal_mode(WAL)", "synchronous(FULL)",
		"secure_delete(ON)", "foreign_keys(ON)"} {
		q.Add("_pragma", p)
	}
	q.Set("_txlock", "immediate")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("sqlite: open: %w", err)
	}
	// One connection: one writer, no "database is locked" between our own goroutines.
	// Fine for a self-hosted server; reads wait for writes.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.verifySettings(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	if err := s.migrate(ctx, path, existed); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) verifySettings(ctx context.Context) error {
	want := map[string]string{
		"journal_mode": "wal", "synchronous": "2", "secure_delete": "1", "foreign_keys": "1",
	}
	for p, w := range want {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+p).Scan(&got); err != nil {
			return fmt.Errorf("sqlite: read %s: %w", p, err)
		}
		if strings.ToLower(got) != w {
			return fmt.Errorf("sqlite: %s is %q, want %q", p, got, w)
		}
	}
	return nil
}

func (s *Store) migrate(ctx context.Context, path string, existed bool) error {
	var v int
	if err := s.db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return fmt.Errorf("sqlite: read user_version: %w", err)
	}
	if v > len(migrations) {
		return store.ErrNewerDatabase
	}
	if v == len(migrations) {
		return nil
	}
	if existed && v > 0 {
		// A copy first: if a step goes wrong, the operator still has the
		// old file. VACUUM INTO refuses an existing target.
		copyPath := fmt.Sprintf("%s.pre-v%d", path, len(migrations))
		if err := s.vacuumInto(ctx, copyPath); err != nil {
			return fmt.Errorf("sqlite: copy before migrating: %w", err)
		}
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("sqlite: migrate: %w", err)
		}
		if _, err := tx.ExecContext(ctx, migrations[i]); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite: migration %d: %w", i+1, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("sqlite: migration %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("sqlite: migration %d: %w", i+1, err)
		}
	}
	var ok string
	if err := s.db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&ok); err != nil || ok != "ok" {
		return errors.New("sqlite: integrity check failed after migrating")
	}
	return nil
}

func (s *Store) vacuumInto(ctx context.Context, path string) error {
	if strings.ContainsAny(path, "\x00") {
		return errors.New("sqlite: invalid backup path")
	}
	if _, err := os.Stat(path); err == nil {
		return errors.New("sqlite: backup target exists")
	}
	// VACUUM INTO takes a literal; bind it as a parameter (no string building).
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// Backup writes a consistent copy (VACUUM INTO) to path, mode 0600.
func (s *Store) Backup(ctx context.Context, path string) error { return s.vacuumInto(ctx, path) }

// tx runs fn in one IMMEDIATE transaction.
func (s *Store) tx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func unix(t time.Time) int64 { return t.Unix() }

// ---------------------------------------------------------------------------
// Vaults

// CreateVault implements store.Store.
func (s *Store) CreateVault(ctx context.Context, v store.NewVault, invite store.Hash, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE invites SET used_at = ? WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?`,
			unix(now), invite[:], unix(now))
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrInviteInvalid
		}
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM vaults WHERE id = ?`, v.ID).Scan(&exists); err != nil {
			return err
		}
		if exists != 0 {
			return store.ErrVaultExists // rollback: the invite stays unused
		}
		rev, err := revInt64(v.HeaderRev)
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx,
			`INSERT INTO vaults (id, header, header_rev, public_key, created_at) VALUES (?, ?, ?, ?, ?)`,
			v.ID, v.Header, rev, v.PublicKey, unix(now))
		return err
	})
}

func revInt64(r uint64) (int64, error) {
	if r < 1 || r > protocol.MaxHeaderRev {
		return 0, errors.New("sqlite: header rev out of range")
	}
	return int64(r), nil
}

// Vault implements store.Store.
func (s *Store) Vault(ctx context.Context, id string) (store.Vault, error) {
	var (
		v       store.Vault
		rev     int64
		created int64
	)
	err := s.db.QueryRowContext(ctx,
		`SELECT id, header, header_rev, public_key, seq, record_count, byte_count, created_at FROM vaults WHERE id = ?`, id).
		Scan(&v.ID, &v.Header, &rev, &v.PublicKey, &v.Seq, &v.RecordCount, &v.ByteCount, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return store.Vault{}, store.ErrNotFound
	}
	if err != nil {
		return store.Vault{}, err
	}
	if rev < 1 {
		return store.Vault{}, errors.New("sqlite: stored header_rev out of range")
	}
	v.HeaderRev = uint64(rev)
	v.CreatedAt = time.Unix(created, 0).UTC()
	return v, nil
}

// ChangeHeader implements store.Store.
func (s *Store) ChangeHeader(ctx context.Context, id, header string, newRev uint64, publicKey string) error {
	rev, err := revInt64(newRev)
	if err != nil || rev < 2 {
		return store.ErrConflict
	}
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE vaults SET header = ?, header_rev = ?, public_key = ? WHERE id = ? AND header_rev = ?`,
			header, rev, publicKey, id, rev-1)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			var exists int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM vaults WHERE id = ?`, id).Scan(&exists); err != nil {
				return err
			}
			if exists == 0 {
				return store.ErrNotFound
			}
			return store.ErrConflict
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE vault_id = ?`, id)
		return err
	})
}

// DeleteVault implements store.Store.
func (s *Store) DeleteVault(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		// Explicit deletes (not only ON DELETE CASCADE) so the intent is visible and a
		// missing foreign_keys setting could never leave rows behind.
		for _, q := range []string{
			`DELETE FROM records WHERE vault_id = ?`,
			`DELETE FROM sessions WHERE vault_id = ?`,
			`DELETE FROM devices WHERE vault_id = ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return err
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM vaults WHERE id = ?`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrNotFound
		}
		return nil
	})
}

// CountVaults implements store.Store.
func (s *Store) CountVaults(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM vaults`).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// Nonces and sessions

// UseNonce implements store.Store.
func (s *Store) UseNonce(ctx context.Context, h store.Hash, expiresAt time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO nonces (nonce_hash, expires_at) VALUES (?, ?) ON CONFLICT (nonce_hash) DO NOTHING`,
		h[:], unix(expiresAt))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func insertSessions(ctx context.Context, tx *sql.Tx, sessions ...store.Session) error {
	for _, se := range sessions {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO sessions (token_hash, vault_id, kind, family, expires_at, device_id) VALUES (?, ?, ?, ?, ?, ?)`,
			se.TokenHash[:], se.VaultID, int(se.Kind), se.Family[:], unix(se.ExpiresAt), se.DeviceID); err != nil {
			return err
		}
	}
	return nil
}

type sessionRow struct {
	s    store.Session
	used bool
}

func readSession(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, h store.Hash) (sessionRow, error) {
	var (
		r       sessionRow
		kind    int
		family  []byte
		expires int64
		used    int
	)
	err := q.QueryRowContext(ctx, `SELECT vault_id, kind, family, expires_at, used, device_id FROM sessions WHERE token_hash = ?`, h[:]).
		Scan(&r.s.VaultID, &kind, &family, &expires, &used, &r.s.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return sessionRow{}, store.ErrUnauthorized
	}
	if err != nil {
		return sessionRow{}, err
	}
	if len(family) != len(r.s.Family) {
		return sessionRow{}, errors.New("sqlite: bad session row")
	}
	r.s.TokenHash = h
	r.s.Kind = store.SessionKind(kind)
	copy(r.s.Family[:], family)
	r.s.ExpiresAt = time.Unix(expires, 0).UTC()
	r.used = used == 1
	return r, nil
}

// Session implements store.Store.
func (s *Store) Session(ctx context.Context, h store.Hash, now time.Time) (store.Session, error) {
	r, err := readSession(ctx, s.db, h)
	if err != nil {
		return store.Session{}, err
	}
	if r.used || !r.s.ExpiresAt.After(now) {
		return store.Session{}, store.ErrUnauthorized
	}
	return r.s, nil
}

// RotateRefresh implements store.Store.
func (s *Store) RotateRefresh(ctx context.Context, old store.Hash, now time.Time, access, refresh store.Session) error {
	var reused, denied bool
	err := s.tx(ctx, func(tx *sql.Tx) error {
		r, err := readSession(ctx, tx, old)
		if err != nil {
			return err
		}
		if r.s.Kind != store.KindRefresh {
			return store.ErrUnauthorized
		}
		if r.used {
			// Reuse of a rotated refresh token: someone else has a copy. End every
			// session of the vault.
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE vault_id = ?`, r.s.VaultID); err != nil {
				return err
			}
			reused = true
			return nil // commit the deletion
		}
		if !r.s.ExpiresAt.After(now) {
			return store.ErrUnauthorized
		}
		allowed, err := deviceAllowed(ctx, tx, r.s.VaultID, r.s.DeviceID)
		if err != nil {
			return err
		}
		if !allowed {
			// The device was revoked: end this login.
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE family = ?`, r.s.Family[:]); err != nil {
				return err
			}
			denied = true
			return nil // commit the deletion
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET used = 1 WHERE token_hash = ?`, old[:]); err != nil {
			return err
		}
		if err := touchDevice(ctx, tx, r.s.VaultID, r.s.DeviceID, now); err != nil {
			return err
		}
		access.VaultID, refresh.VaultID = r.s.VaultID, r.s.VaultID
		access.Family, refresh.Family = r.s.Family, r.s.Family
		access.DeviceID, refresh.DeviceID = r.s.DeviceID, r.s.DeviceID
		return insertSessions(ctx, tx, access, refresh)
	})
	if err == nil && denied {
		return store.ErrUnauthorized
	}
	if err == nil && reused {
		return store.ErrRefreshReuse
	}
	return err
}

// deviceAllowed reports whether a session's device still exists and is not revoked.
func deviceAllowed(ctx context.Context, tx *sql.Tx, vaultID, deviceID string) (bool, error) {
	var revoked sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT revoked_at FROM devices WHERE vault_id = ? AND device_id = ?`, vaultID, deviceID).Scan(&revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // a session's device row never disappears while the vault exists
	}
	return err == nil && !revoked.Valid, err
}

// touchDevice moves a device's last-seen day to now.
func touchDevice(ctx context.Context, tx *sql.Tx, vaultID, deviceID string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `UPDATE devices SET last_seen_day = ? WHERE vault_id = ? AND device_id = ?`,
		store.Day(now), vaultID, deviceID)
	return err
}

// LoginSessions implements store.Store.
func (s *Store) LoginSessions(ctx context.Context, now time.Time, access, refresh store.Session) error {
	if access.VaultID != refresh.VaultID || access.DeviceID != refresh.DeviceID || access.DeviceID == "" {
		return errors.New("sqlite: invalid login sessions")
	}
	vaultID, deviceID := access.VaultID, access.DeviceID
	return s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		err := tx.QueryRowContext(ctx, `SELECT 1 FROM vaults WHERE id = ?`, vaultID).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		var revoked sql.NullInt64
		err = tx.QueryRowContext(ctx, `SELECT revoked_at FROM devices WHERE vault_id = ? AND device_id = ?`, vaultID, deviceID).Scan(&revoked)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			day := store.Day(now)
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO devices (vault_id, device_id, created_day, last_seen_day) VALUES (?, ?, ?, ?)`,
				vaultID, deviceID, day, day); err != nil {
				return err
			}
		case err != nil:
			return err
		case revoked.Valid:
			return store.ErrDeviceRevoked
		default:
			if err := touchDevice(ctx, tx, vaultID, deviceID, now); err != nil {
				return err
			}
		}
		return insertSessions(ctx, tx, access, refresh)
	})
}

// Devices implements store.Store.
func (s *Store) Devices(ctx context.Context, vaultID string) ([]store.Device, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT device_id, created_day, last_seen_day, revoked_at IS NOT NULL FROM devices
		 WHERE vault_id = ? ORDER BY created_day, rowid`, vaultID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.Device{}
	for rows.Next() {
		var d store.Device
		if err := rows.Scan(&d.ID, &d.CreatedDay, &d.LastSeenDay, &d.Revoked); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevice implements store.Store.
func (s *Store) RevokeDevice(ctx context.Context, vaultID, deviceID string, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE devices SET revoked_at = COALESCE(revoked_at, ?) WHERE vault_id = ? AND device_id = ?`,
			unix(now), vaultID, deviceID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return store.ErrNotFound
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE vault_id = ? AND device_id = ?`, vaultID, deviceID)
		return err
	})
}

// EndFamily implements store.Store.
func (s *Store) EndFamily(ctx context.Context, family store.Hash) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE family = ?`, family[:])
	return err
}

// ---------------------------------------------------------------------------
// Records

// Pull implements store.Store.
func (s *Store) Pull(ctx context.Context, vaultID string, since int64, limit int, maxBytes int64) ([]protocol.Record, int64, bool, error) {
	if limit < 1 {
		limit = 1
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, wrapped_key, blob, vv, deleted, modified_at, modified_by, seq, size FROM records
		 WHERE vault_id = ? AND seq > ? ORDER BY seq LIMIT ?`, vaultID, since, limit+1)
	if err != nil {
		return nil, 0, false, err
	}
	defer rows.Close()
	out := []protocol.Record{}
	last := since
	var total int64
	more := false
	for rows.Next() {
		var (
			r        protocol.Record
			wk, blob []byte
			deleted  int
			seq      int64
			size     int64
		)
		if err := rows.Scan(&r.ID, &wk, &blob, &r.VV, &deleted, &r.ModifiedAt, &r.ModifiedBy, &seq, &size); err != nil {
			return nil, 0, false, err
		}
		if len(out) == limit || (len(out) > 0 && total+size > maxBytes) {
			more = true
			break
		}
		r.WrappedKey = protocol.EncodeBase64(wk)
		r.Blob = protocol.EncodeBase64(blob)
		r.Deleted = deleted == 1
		out = append(out, r)
		total += size
		last = seq
	}
	if err := rows.Err(); err != nil {
		return nil, 0, false, err
	}
	return out, last, more, nil
}

type storedRow struct {
	rec  protocol.Record
	vv   protocol.VersionVector
	size int64
}

// Push implements store.Store.
func (s *Store) Push(ctx context.Context, vaultID string, records []protocol.Record, sizes []int, limits store.Limits) (store.PushResult, error) {
	if len(records) != len(sizes) {
		return store.PushResult{}, errors.New("sqlite: sizes do not match records")
	}
	for _, n := range sizes {
		if limits.MaxRecordBytes > 0 && int64(n) > limits.MaxRecordBytes {
			return store.PushResult{}, store.ErrQuota
		}
	}
	var res store.PushResult
	err := s.tx(ctx, func(tx *sql.Tx) error {
		res = store.PushResult{Accepted: []string{}, Conflicts: []protocol.Record{}}
		var seq, count, bytes int64
		err := tx.QueryRowContext(ctx, `SELECT seq, record_count, byte_count FROM vaults WHERE id = ?`, vaultID).
			Scan(&seq, &count, &bytes)
		if errors.Is(err, sql.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		oldCount, oldBytes := count, bytes
		for i, rec := range records {
			in, err := protocol.ParseVersionVector([]byte(rec.VV))
			if err != nil {
				return err // Validate ran before; can't happen
			}
			cur, found, err := readRecord(ctx, tx, vaultID, rec.ID)
			if err != nil {
				return err
			}
			if found {
				switch in.Compare(cur.vv) {
				case protocol.Equal:
					res.Accepted = append(res.Accepted, rec.ID)
					continue
				case protocol.Before, protocol.Concurrent:
					res.Conflicts = append(res.Conflicts, cur.rec)
					continue
				}
			}
			wk, err1 := protocol.DecodeBase64(rec.WrappedKey)
			blob, err2 := protocol.DecodeBase64(rec.Blob)
			if err := errors.Join(err1, err2); err != nil {
				return err
			}
			seq++
			size := int64(sizes[i])
			if found {
				bytes += size - cur.size
				_, err = tx.ExecContext(ctx,
					`UPDATE records SET wrapped_key = ?, blob = ?, vv = ?, deleted = ?, modified_at = ?, modified_by = ?, seq = ?, size = ?
					 WHERE vault_id = ? AND id = ?`,
					wk, blob, rec.VV, boolInt(rec.Deleted), rec.ModifiedAt, rec.ModifiedBy, seq, size, vaultID, rec.ID)
			} else {
				count++
				bytes += size
				_, err = tx.ExecContext(ctx,
					`INSERT INTO records (vault_id, id, wrapped_key, blob, vv, deleted, modified_at, modified_by, seq, size)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					vaultID, rec.ID, wk, blob, rec.VV, boolInt(rec.Deleted), rec.ModifiedAt, rec.ModifiedBy, seq, size)
			}
			if err != nil {
				return err
			}
			res.Accepted = append(res.Accepted, rec.ID)
		}
		// Quotas on the result: over a limit AND growing → refuse all (edits that keep or
		// shrink a full vault still work, also after an operator lowered a limit).
		if (limits.MaxRecords > 0 && count > limits.MaxRecords && count > oldCount) ||
			(limits.MaxVaultBytes > 0 && bytes > limits.MaxVaultBytes && bytes > oldBytes) {
			return store.ErrQuota
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vaults SET seq = ?, record_count = ?, byte_count = ? WHERE id = ?`,
			seq, count, bytes, vaultID); err != nil {
			return err
		}
		res.Seq = seq
		return nil
	})
	if err != nil {
		return store.PushResult{}, err
	}
	return res, nil
}

func readRecord(ctx context.Context, tx *sql.Tx, vaultID, id string) (storedRow, bool, error) {
	var (
		r        storedRow
		wk, blob []byte
		deleted  int
	)
	err := tx.QueryRowContext(ctx,
		`SELECT wrapped_key, blob, vv, deleted, modified_at, modified_by, size FROM records WHERE vault_id = ? AND id = ?`,
		vaultID, id).Scan(&wk, &blob, &r.rec.VV, &deleted, &r.rec.ModifiedAt, &r.rec.ModifiedBy, &r.size)
	if errors.Is(err, sql.ErrNoRows) {
		return storedRow{}, false, nil
	}
	if err != nil {
		return storedRow{}, false, err
	}
	r.rec.ID = id
	r.rec.WrappedKey = protocol.EncodeBase64(wk)
	r.rec.Blob = protocol.EncodeBase64(blob)
	r.rec.Deleted = deleted == 1
	if r.vv, err = protocol.ParseVersionVector([]byte(r.rec.VV)); err != nil {
		return storedRow{}, false, fmt.Errorf("sqlite: stored vv: %w", err)
	}
	return r, true, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// Invites

// CreateInvite implements store.Store.
func (s *Store) CreateInvite(ctx context.Context, inv store.Invite) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO invites (id, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		inv.ID, inv.TokenHash[:], unix(inv.CreatedAt), unix(inv.ExpiresAt))
	return err
}

// Invites implements store.Store.
func (s *Store) Invites(ctx context.Context) ([]store.Invite, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, token_hash, created_at, expires_at, used_at FROM invites ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.Invite
	for rows.Next() {
		var (
			inv              store.Invite
			h                []byte
			created, expires int64
			used             sql.NullInt64
		)
		if err := rows.Scan(&inv.ID, &h, &created, &expires, &used); err != nil {
			return nil, err
		}
		if len(h) != len(inv.TokenHash) {
			return nil, errors.New("sqlite: bad invite row")
		}
		copy(inv.TokenHash[:], h)
		inv.CreatedAt = time.Unix(created, 0).UTC()
		inv.ExpiresAt = time.Unix(expires, 0).UTC()
		if used.Valid {
			inv.UsedAt = time.Unix(used.Int64, 0).UTC()
		}
		out = append(out, inv)
	}
	return out, rows.Err()
}

// RevokeInvite implements store.Store.
func (s *Store) RevokeInvite(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM invites WHERE id = ? AND used_at IS NULL`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return store.ErrNotFound
	}
	return nil
}

// CountUsableInvites implements store.Store.
func (s *Store) CountUsableInvites(ctx context.Context, now time.Time) (int64, error) {
	var n int64
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE used_at IS NULL AND expires_at > ?`, unix(now)).Scan(&n)
	return n, err
}

// DeleteExpired implements store.Store.
func (s *Store) DeleteExpired(ctx context.Context, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, q := range []string{
			`DELETE FROM nonces WHERE expires_at <= ?`,
			`DELETE FROM sessions WHERE expires_at <= ?`,
			`DELETE FROM invites WHERE used_at IS NULL AND expires_at <= ?`,
		} {
			if _, err := tx.ExecContext(ctx, q, unix(now)); err != nil {
				return err
			}
		}
		return nil
	})
}
