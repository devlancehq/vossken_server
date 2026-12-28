package server_test

import (
	"os/exec"
	"strings"
	"testing"
)

// TestImportRule: the server never imports anything of core except core/protocol (it never
// decrypts and never runs Argon2), and only the allowed modules.
func TestImportRule(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", "./...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	allowed := []string{
		"github.com/devlancehq/vossken_server",
		"github.com/devlancehq/vossken_core/protocol",
		"modernc.org/", "rsc.io/qr", "golang.org/x/", "github.com/dustin/go-humanize", "github.com/google/uuid",
		"github.com/mattn/go-isatty", "github.com/ncruces/go-strftime", "github.com/remyoudompheng/bigfft",
	}
	for _, p := range strings.Fields(string(out)) {
		ok := false
		for _, a := range allowed {
			if p == a || strings.HasPrefix(p, a+"/") || (strings.HasSuffix(a, "/") && strings.HasPrefix(p, a)) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("not allowed: %s", p)
		}
	}
}
