package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// GET /v1/agents answers only for a service the operator granted list_agents:
// a bad token is refused, a service without the permission is refused, and the
// answer lists ordinary agents in ID order, disabled ones included, never
// cached.
func TestServiceAgentListRequiresPermission(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	secret := func(name string) config.Secret { return config.Secret(name + "-token-of-at-least-32-characters") }
	cfg := &config.Config{
		Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))},
		Agents: []config.AgentConfig{
			{ID: "agent-b", Enabled: true, PublicKeys: []string{key}},
			{ID: "agent-a", Enabled: true, PublicKeys: []string{key}},
		},
		Services: []config.ServiceConfig{
			{ID: "ilekun", DisplayName: "Ilekun", Enabled: true, ServiceTokens: []config.Secret{secret("ilekun")}, CallbackOrigin: "https://ilekun.test", ValidationCallbackToken: secret("ilekun-callback"), ListAgents: true},
			{ID: "inventory", DisplayName: "Inventory", Enabled: true, ServiceTokens: []config.Secret{secret("inventory")}, CallbackOrigin: "https://inventory.test", ValidationCallbackToken: secret("inventory-callback")},
		},
	}
	persistent, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	// A principal-issuer principal has a dotted agents row and is not a
	// registration, so it must never appear.
	if err := persistent.SetIssuedPrincipalEnabled(ctx, "ilekun.bearer-1", true, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.SetAgentEnabled(ctx, "agent-a", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	server, err := New(cfg, authority.New(cfg, persistent))
	if err != nil {
		t.Fatal(err)
	}
	handler := server.ServiceHandler()
	call := func(token string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/v1/agents", nil)
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, request)
		return out
	}
	for _, test := range []struct {
		name, token string
	}{
		{"no token", ""},
		{"unknown token", strings.Repeat("x", 40)},
		{"wrong scheme", "Token " + secret("ilekun").Value()},
	} {
		out := call(test.token)
		if out.Code != http.StatusUnauthorized || !strings.Contains(out.Body.String(), `{"error":{"code":"service_token_invalid"`) {
			t.Fatalf("%s: %d %s", test.name, out.Code, out.Body.String())
		}
	}
	// A registered service the operator did not grant the permission cannot
	// enumerate agents, even though it authenticates fine.
	out := call(secret("inventory").Value())
	if out.Code != http.StatusForbidden || !strings.Contains(out.Body.String(), `{"error":{"code":"agent_list_not_permitted","message":"This service is not permitted to list agents.`) {
		t.Fatalf("without list_agents: %d %s", out.Code, out.Body.String())
	}
	// A disabled service cannot read the list either.
	if err := persistent.SetServiceEnabledAs(ctx, "ilekun", false, "human", "operator", 0, now); err != nil {
		t.Fatal(err)
	}
	if out := call(secret("ilekun").Value()); out.Code != http.StatusUnauthorized {
		t.Fatalf("disabled service: %d %s", out.Code, out.Body.String())
	}
	if err := persistent.SetServiceEnabledAs(ctx, "ilekun", true, "human", "operator", 0, now); err != nil {
		t.Fatal(err)
	}
	out = call(secret("ilekun").Value())
	if out.Code != http.StatusOK {
		t.Fatalf("permitted: %d %s", out.Code, out.Body.String())
	}
	if got := out.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q, want no-store", got)
	}
	if got := out.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type=%q", got)
	}
	// Ilekun parses this strictly, so the exact bytes are pinned: agents as the
	// only field, each agent as id and enabled and nothing else, in ID order.
	if got, want := strings.TrimSpace(out.Body.String()), `{"agents":[{"id":"agent-a","enabled":false},{"id":"agent-b","enabled":true}]}`; got != want {
		t.Fatalf("body=%s want %s", got, want)
	}
	var body struct {
		Agents []struct {
			ID      string `json:"id"`
			Enabled bool   `json:"enabled"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(out.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Agents) != 2 || body.Agents[0].ID != "agent-a" || body.Agents[0].Enabled || body.Agents[1].ID != "agent-b" || !body.Agents[1].Enabled {
		t.Fatalf("agents=%s", out.Body.String())
	}
	if strings.Contains(out.Body.String(), "ilekun.bearer-1") {
		t.Fatalf("issued principal leaked: %s", out.Body.String())
	}
}
