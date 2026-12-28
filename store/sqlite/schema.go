package sqlite

// Schema migrations, one step per database version (version 1 is the first). Steps are
// embedded and keyed by PRAGMA user_version; each step and its version bump run in one
// transaction; forward only. A database newer than this binary is refused. Before migrating
// an existing database, a copy is written next to it (<db>.pre-v<N>).
//
// Times are unix seconds (INTEGER). vv and modified_at are TEXT kept byte-for-byte (they are
// bound into the record's AAD on the devices); blob and wrapped_key are the decoded bytes
// (re-encoded as canonical base64 on the way out, so the wire bytes are the same).
var migrations = []string{
	// v1
	`CREATE TABLE vaults (
		id           TEXT PRIMARY KEY,
		header       TEXT NOT NULL,
		header_rev   INTEGER NOT NULL CHECK (header_rev >= 1),
		public_key   TEXT NOT NULL,
		seq          INTEGER NOT NULL DEFAULT 0 CHECK (seq >= 0),
		record_count INTEGER NOT NULL DEFAULT 0 CHECK (record_count >= 0),
		byte_count   INTEGER NOT NULL DEFAULT 0 CHECK (byte_count >= 0),
		created_at   INTEGER NOT NULL
	) STRICT;
	CREATE TABLE records (
		vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
		id          TEXT NOT NULL,
		wrapped_key BLOB NOT NULL,
		blob        BLOB NOT NULL,
		vv          TEXT NOT NULL,
		deleted     INTEGER NOT NULL CHECK (deleted IN (0, 1)),
		modified_at TEXT NOT NULL,
		modified_by TEXT NOT NULL,
		seq         INTEGER NOT NULL,
		size        INTEGER NOT NULL CHECK (size > 0),
		PRIMARY KEY (vault_id, id)
	) STRICT;
	CREATE UNIQUE INDEX records_seq ON records (vault_id, seq);
	CREATE TABLE sessions (
		token_hash BLOB PRIMARY KEY,
		vault_id   TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
		kind       INTEGER NOT NULL CHECK (kind IN (1, 2)),
		family     BLOB NOT NULL,
		expires_at INTEGER NOT NULL,
		used       INTEGER NOT NULL DEFAULT 0 CHECK (used IN (0, 1)),
		device_id  TEXT NOT NULL
	) STRICT;
	CREATE INDEX sessions_vault ON sessions (vault_id);
	CREATE INDEX sessions_family ON sessions (family);
	CREATE INDEX sessions_expiry ON sessions (expires_at);
	CREATE INDEX sessions_device ON sessions (vault_id, device_id);
	CREATE TABLE devices (
		vault_id      TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
		device_id     TEXT NOT NULL,
		created_day   TEXT NOT NULL,
		last_seen_day TEXT NOT NULL,
		revoked_at    INTEGER,
		PRIMARY KEY (vault_id, device_id)
	) STRICT;
	CREATE TABLE nonces (
		nonce_hash BLOB PRIMARY KEY,
		expires_at INTEGER NOT NULL
	) STRICT;
	CREATE INDEX nonces_expiry ON nonces (expires_at);
	CREATE TABLE invites (
		id         TEXT PRIMARY KEY,
		token_hash BLOB NOT NULL UNIQUE,
		created_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		used_at    INTEGER
	) STRICT;`,
}
