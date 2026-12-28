// Package policy decides who may register a new vault and which quotas a vault gets. The
// self-hosted server has two sign-up policies: invite (default) and closed. There is no
// "open" policy. The interface stays so a later `cloud` project can bring plans without
// changing `server`.
package policy

import (
	"errors"

	"github.com/devlancehq/vossken_server/store"
)

// SignUp is the sign-up policy.
type SignUp string

const (
	// SignUpInvite: a new vault needs a valid, unused, unexpired single-use invite.
	SignUpInvite SignUp = "invite"
	// SignUpClosed: no new vaults. Existing vaults keep working.
	SignUpClosed SignUp = "closed"
)

// ErrUnknownSignUp: any other value. The server refuses to start (fail closed).
var ErrUnknownSignUp = errors.New("policy: sign-up policy must be invite or closed")

// ParseSignUp accepts exactly "invite" or "closed".
func ParseSignUp(s string) (SignUp, error) {
	switch SignUp(s) {
	case SignUpInvite, SignUpClosed:
		return SignUp(s), nil
	}
	return "", ErrUnknownSignUp
}

// Policy is what the API asks before register and push.
type Policy interface {
	// CanRegister reports whether new vaults may be created at all. When true, an invite is
	// always required as well (checked inside the store's register transaction).
	CanRegister() bool
	// Limits returns the quotas for a vault.
	Limits(vaultID string) store.Limits
}

// Default is the self-hosted policy: one sign-up rule and the same limits for every vault.
type Default struct {
	signUp SignUp
	limits store.Limits
}

// New returns the default policy. Every limit must be positive.
func New(signUp SignUp, limits store.Limits) (*Default, error) {
	if _, err := ParseSignUp(string(signUp)); err != nil {
		return nil, err
	}
	if limits.MaxRecords < 1 || limits.MaxRecordBytes < 1 || limits.MaxVaultBytes < 1 {
		return nil, errors.New("policy: every limit must be positive")
	}
	return &Default{signUp: signUp, limits: limits}, nil
}

// CanRegister implements Policy.
func (d *Default) CanRegister() bool { return d.signUp == SignUpInvite }

// Limits implements Policy.
func (d *Default) Limits(string) store.Limits { return d.limits }
