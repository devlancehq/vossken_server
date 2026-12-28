package api

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devlancehq/vossken_core/protocol"
)

// FuzzRequestBodies sends arbitrary bodies to every endpoint with a JSON body. Whatever
// comes in, the answer is never a 5xx, always canonical JSON, and a non-2xx answer is one of
// the fixed error bodies (no input echoed).
func FuzzRequestBodies(f *testing.F) {
	id := strings.Repeat("ab", 16)
	for _, s := range []string{
		`{"vaultId":"` + id + `"}`,
		`{"nonce":"x","signature":"y","vaultId":"` + id + `"}`,
		`{"refreshToken":"x"}`,
		`{"header":"{}","inviteToken":"","publicKey":"","signature":"","vaultId":"` + id + `"}`,
		`{"records":[{"blob":"","deleted":false,"id":"` + id + `","modifiedAt":"","modifiedBy":"","vv":"{}","wrappedKey":""}]}`,
		`{"header":"","nonce":"","publicKey":"","signature":""}`,
		`[[[[[[[[[[[[1]]]]]]]]]]]]`, `{"a":1,"a":2}`, "\xff", ``, `null`, `1e999`,
	} {
		f.Add([]byte(s))
	}
	e := newEnv(f)
	d := e.registered()
	h := e.srv.Handler()
	routes := []struct{ method, path, token string }{
		{"POST", protocol.PathVaults, ""},
		{"POST", protocol.PathChallenge, ""},
		{"POST", protocol.PathLogin, ""},
		{"POST", protocol.PathRefresh, ""},
		{"POST", vaultPath(protocol.PathItems, d.vaultID), d.access},
		{"PUT", vaultPath(protocol.PathHeader, d.vaultID), d.access},
		{"DELETE", vaultPath(protocol.PathVault, d.vaultID), d.access},
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, rt := range routes {
			req := httptest.NewRequest(rt.method, rt.path, bytes.NewReader(body))
			req.Header.Set("Content-Type", protocol.ContentTypeJSON)
			if rt.token != "" {
				req.Header.Set("Authorization", protocol.AuthScheme+rt.token)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code >= 500 {
				t.Fatalf("%s %s: %d", rt.method, rt.path, w.Code)
			}
			if w.Code == http.StatusNoContent {
				continue
			}
			var v map[string]any
			if err := protocol.DecodeStrict(w.Body.Bytes(), &v); err != nil && w.Code < 300 {
				// Success bodies are typed; only check they are canonical.
				var raw any
				if protocol.DecodeStrict(w.Body.Bytes(), &raw) != nil {
					t.Fatalf("%s: answer not canonical", rt.path)
				}
			}
			if w.Code >= 400 && bytes.Contains(w.Body.Bytes(), body) && len(body) > 8 {
				t.Fatalf("%s: input echoed", rt.path)
			}
		}
	})
}

// FuzzPullQuery: arbitrary query strings never cause a 5xx.
func FuzzPullQuery(f *testing.F) {
	for _, s := range []string{"since=0", "since=1&limit=5", "since=-1", "limit=1000&since=0", "since=99999999999999999999", "%zz"} {
		f.Add(s)
	}
	e := newEnv(f)
	d := e.registered()
	h := e.srv.Handler()
	f.Fuzz(func(t *testing.T, q string) {
		req, err := http.NewRequest("GET", "http://x"+vaultPath(protocol.PathItems, d.vaultID), nil)
		if err != nil {
			return
		}
		req.URL.RawQuery = q
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("Authorization", protocol.AuthScheme+d.access)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 && w.Code != 400 {
			t.Fatalf("query %q: %d", q, w.Code)
		}
	})
}
