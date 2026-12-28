package policy

import (
	"testing"

	"github.com/devlancehq/vossken_server/store"
)

func TestParseSignUp(t *testing.T) {
	for _, s := range []string{"invite", "closed"} {
		if _, err := ParseSignUp(s); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, s := range []string{"open", "", "Invite", "cloud"} {
		if _, err := ParseSignUp(s); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
}

func TestPolicy(t *testing.T) {
	l := store.Limits{MaxRecords: 1, MaxRecordBytes: 1, MaxVaultBytes: 1}
	p, err := New(SignUpInvite, l)
	if err != nil || !p.CanRegister() || p.Limits("x") != l {
		t.Fatal(err)
	}
	if p, _ := New(SignUpClosed, l); p.CanRegister() {
		t.Fatal("closed allows register")
	}
	if _, err := New("open", l); err == nil {
		t.Fatal("open accepted")
	}
	if _, err := New(SignUpInvite, store.Limits{}); err == nil {
		t.Fatal("zero limits accepted")
	}
}
