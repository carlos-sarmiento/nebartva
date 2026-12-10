package httpapi

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestOperatorPolicyRoutes(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Browser = testBrowser()
	cfg.Server.PublicOrigin = "https://" + testOperatorHost
	persistent, err := store.Open(t.Context(), filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, authority.New(cfg, persistent))
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, body string, authenticated, csrf bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, cfg.Server.PublicOrigin+"/operator/api/policy", strings.NewReader(body))
		if authenticated {
			asOperator(r, "operator", "session-1")
		}
		if csrf {
			withCSRF(s, r, "operator", "session-1")
		}
		w := httptest.NewRecorder()
		s.PublicHandler().ServeHTTP(w, r)
		return w
	}
	if w := call("GET", "", false, false); w.Code != 401 {
		t.Fatalf("anonymous read: %d", w.Code)
	}
	w := call("GET", "", true, false)
	var view authority.PolicyView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &view) != nil || view.Revision != 1 || !view.RequestAttestation || !view.Ikat || view.Policy.RequestSigners[0].ID != "local" {
		t.Fatalf("read: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "replay_fingerprint_key") || strings.Contains(w.Body.String(), "bot_token") {
		t.Fatal("policy read exposed a configuration secret")
	}
	save := func(revision int64, mutate func(*config.Policy)) string {
		policy := view.Policy
		policy.RequestSigners = append([]config.RequestSignerConfig{}, policy.RequestSigners...)
		mutate(&policy)
		body, _ := json.Marshal(map[string]any{"expected_revision": revision, "policy": policy})
		return string(body)
	}
	if w := call("POST", save(1, func(*config.Policy) {}), true, false); w.Code != 403 {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	for _, c := range []struct {
		body, want string
		code       int
	}{
		{`{"expected_revision":1}`, "invalid_request", 400},
		{`{"expected_revision":1,"policy":{"unknown":true}}`, "invalid_request", 400},
		{save(1, func(p *config.Policy) { p.RequestSigners[0].AllowedRuntimes = nil }), `requires a unique id, keys, and runtimes`, 409},
		{save(7, func(p *config.Policy) { p.RejectAgentScopeChecks = true }), "policy_revision_conflict", 409},
	} {
		if w := call("POST", c.body, true, true); w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s: %d %s", c.body, w.Code, w.Body.String())
		}
	}
	if w := call("POST", save(1, func(p *config.Policy) { p.RejectAgentScopeChecks = true; p.Requests.LifetimeSeconds = 3600 }), true, true); w.Code != 200 || !strings.Contains(w.Body.String(), `"revision":2`) {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := call("GET", "", true, false); !strings.Contains(w.Body.String(), `"reject_agent_scope_checks":true`) || !strings.Contains(w.Body.String(), `"lifetime_seconds":3600`) {
		t.Fatalf("saved policy not returned: %s", w.Body.String())
	}
}
