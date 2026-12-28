// Package store defines what the server keeps and the rules every storage backend must
// enforce inside its transactions. The default backend is SQLite (store/sqlite); the
// conformance suite store/storetest must pass for every backend (the later `cloud` project
// brings its own).
//
// A Store holds only ciphertext and metadata: vault headers (public KDF params + wrapped
// account key), login public keys, record rows as the devices sent them, hashes of tokens,
// used nonces and invites. Nothing in it can decrypt a vault or allows offline password guessing.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/devlancehq/vossken_core/protocol"
)

// Errors every backend returns (callers use errors.Is).
var (
	ErrNotFound      = errors.New("store: not found")
	ErrVaultExists   = errors.New("store: vault exists")
	ErrInviteInvalid = errors.New("store: invite not valid") // unknown, used or expired: one error
	ErrConflict      = errors.New("store: conflict")         // header rev is not current + 1
	ErrQuota         = errors.New("store: quota exceeded")
	ErrRefreshReuse  = errors.New("store: refresh token reused") // all sessions of the vault ended
	ErrUnauthorized  = errors.New("store: session not valid")
	ErrNewerDatabase = errors.New("store: the database was written by a newer server version")
	ErrDeviceRevoked = errors.New("store: device revoked") // the device was signed out of sync
)

// Hash is a SHA-256 of a token, nonce or invite. The store never sees the values.
type Hash [32]byte

// Vault is one registered vault.
type Vault struct {
	ID          string
	Header      string // canonical header bytes (protocol.Header)
	HeaderRev   uint64
	PublicKey   string // login public key, standard base64
	Seq         int64  // last record seq; never goes backwards
	RecordCount int64  // rows incl. tombstones
	ByteCount   int64  // sum of decoded blob + wrapped key bytes
	CreatedAt   time.Time
}

// NewVault is what register stores.
type NewVault struct {
	ID        string
	Header    string
	HeaderRev uint64
	PublicKey string
}

// Limits are the per-vault quotas. Zero means "no limit" only in tests; the
// server's config never allows zero.
type Limits struct {
	MaxRecords     int64 // rows per vault incl. tombstones
	MaxRecordBytes int64 // decoded blob + wrapped key per row
	MaxVaultBytes  int64 // sum over the vault
}

// SessionKind tells access and refresh tokens apart.
type SessionKind int

const (
	KindAccess  SessionKind = 1
	KindRefresh SessionKind = 2
)

// Session is one token (only its hash is stored). Family groups the access + refresh tokens
// of one login and its rotations, so logout ends exactly that login.
type Session struct {
	TokenHash Hash
	VaultID   string
	Kind      SessionKind
	Family    Hash
	ExpiresAt time.Time
	DeviceID  string // the device this login belongs to
}

// Device is the server's row for one device of a vault: metadata
// only, never a name. Days are UTC "YYYY-MM-DD"; LastSeenDay moves on login and refresh.
type Device struct {
	ID          string
	CreatedDay  string
	LastSeenDay string
	Revoked     bool
}

// Day is the UTC day of t as stored for devices ("YYYY-MM-DD").
func Day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// Invite is an invite as listed (never the token).
type Invite struct {
	ID        string // short public ID for list / revoke
	TokenHash Hash
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    time.Time // zero if unused
}

// PushResult is the outcome of an accepted push.
type PushResult struct {
	Accepted  []string          // IDs stored or already equal
	Conflicts []protocol.Record // server rows for older / concurrent records
	Seq       int64             // vault seq after the push
}

// Store is the storage of one server. Every method is one transaction (or a single read)
// and safe for concurrent use. Times come from the caller (tests use a fake clock).
type Store interface {
	// CreateVault registers a vault and consumes the invite in ONE transaction: the invite
	// must exist, be unused and not expired at now (else ErrInviteInvalid, checked first, so
	// an existing vault ID is never revealed without a valid invite); then the vault ID must
	// be free (else ErrVaultExists). On any error nothing changes and the invite stays unused.
	CreateVault(ctx context.Context, v NewVault, invite Hash, now time.Time) error
	// Vault returns a vault or ErrNotFound.
	Vault(ctx context.Context, id string) (Vault, error)
	// ChangeHeader stores a new header + login public key only if newRev = current + 1
	// (else ErrConflict) and ends every session of the vault, in one transaction.
	ChangeHeader(ctx context.Context, id, header string, newRev uint64, publicKey string) error
	// DeleteVault deletes the vault and every row that belongs to it (records, sessions,
	// devices) in one transaction. ErrNotFound if it doesn't exist.
	DeleteVault(ctx context.Context, id string) error
	// CountVaults returns the number of vaults.
	CountVaults(ctx context.Context) (int64, error)

	// UseNonce records a nonce as used until expiresAt and reports whether it was new: false
	// means it was used before (a replay). Only nonces that came with a valid signature are
	// recorded, so failed attempts never write.
	UseNonce(ctx context.Context, h Hash, expiresAt time.Time) (bool, error)

	// Session looks a token up by its hash: ErrUnauthorized if unknown, used or expired at now.
	Session(ctx context.Context, h Hash, now time.Time) (Session, error)
	// RotateRefresh marks the refresh token used and stores the new pair, in one
	// transaction. A refresh token that was already used → every session of its vault is
	// deleted and ErrRefreshReuse returned. Unknown / expired / not a refresh token →
	// ErrUnauthorized. The new sessions take the old one's vault, family and device. A
	// session of a revoked device → ErrUnauthorized and its family is deleted; otherwise the
	// device's last-seen day moves to now.
	RotateRefresh(ctx context.Context, old Hash, now time.Time, access, refresh Session) error
	// EndFamily deletes every session of one login (logout).
	EndFamily(ctx context.Context, family Hash) error

	// LoginSessions stores the access + refresh pair of a login in one transaction. Both
	// sessions carry the same VaultID and a DeviceID. A revoked device → ErrDeviceRevoked
	// and nothing is stored; otherwise the device row is created (created and last-seen day
	// = today) or its last-seen day is updated. The vault must exist (ErrNotFound).
	LoginSessions(ctx context.Context, now time.Time, access, refresh Session) error
	// Devices lists the device rows of a vault, oldest first.
	Devices(ctx context.Context, vaultID string) ([]Device, error)
	// RevokeDevice marks a device revoked (once; later calls change nothing) and deletes
	// every session bound to it, in one transaction. ErrNotFound if the vault has no such
	// device row.
	RevokeDevice(ctx context.Context, vaultID, deviceID string, now time.Time) error

	// Pull returns rows with seq > since in seq order: at most limit rows and, after the
	// first row, no more than maxBytes of row data; more = rows are left. seq = the last
	// returned row's seq, or since when none.
	Pull(ctx context.Context, vaultID string, since int64, limit int, maxBytes int64) (rows []protocol.Record, seq int64, more bool, err error)
	// Push stores records all-or-nothing. sizes[i] is records[i]'s size
	// (protocol.Record.Validate). Per record: no row or newer → stored with the next seq;
	// equal → accepted, unchanged; older or concurrent → conflict, server row returned.
	// Any row over MaxRecordBytes, or a result over MaxRecords / MaxVaultBytes that also
	// grows the vault → ErrQuota and nothing stored (edits that don't grow it still work).
	Push(ctx context.Context, vaultID string, records []protocol.Record, sizes []int, limits Limits) (PushResult, error)

	// CreateInvite stores an invite.
	CreateInvite(ctx context.Context, inv Invite) error
	// Invites lists every invite, newest first.
	Invites(ctx context.Context) ([]Invite, error)
	// RevokeInvite deletes an unused invite by ID (ErrNotFound if unknown or already used).
	RevokeInvite(ctx context.Context, id string) error
	// CountUsableInvites returns the number of unused, unexpired invites at now.
	CountUsableInvites(ctx context.Context, now time.Time) (int64, error)

	// DeleteExpired removes expired used nonces and sessions and expired unused invites.
	DeleteExpired(ctx context.Context, now time.Time) error
	// Backup writes a consistent copy of the whole store to path (which must not exist).
	Backup(ctx context.Context, path string) error
	// Close releases the store.
	Close() error
}
