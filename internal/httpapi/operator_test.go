package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestOperatorRegistrationAndHistoryBoundary(t *testing.T) {
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://nebartva.example.test"}, Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))}, Browser: testBrowser(), Agents: []config.AgentConfig{{ID: "startup", Enabled: false, PublicKeys: []string{"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE"}}}}
	persistent, err := store.Open(t.Context(), t.TempDir())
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
	request := func(method, path, body string, authenticated, csrf bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, cfg.Server.PublicOrigin+"/operator/api/"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:4321"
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
	for _, path := range []string{"authorizations", "requests", "agent-keys?id=fossil", "snapshot"} {
		if w := request("GET", path, "", false, false); w.Code != 401 {
			t.Fatalf("unauthenticated %s: %d", path, w.Code)
		}
	}
	body := `{"id":"fossil","create":true,"enabled":true,"public_keys":["YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWE"]}`
	if w := request("POST", "registrations/agent", body, true, false); w.Code != 403 {
		t.Fatalf("missing CSRF: %d", w.Code)
	}
	if w := request("POST", "registrations/agent", body, true, true); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "registrations/agent", body, true, true); w.Code != 409 {
		t.Fatal("duplicate create accepted")
	}
	if w := request("GET", "agent-keys?id=fossil", "", true, false); !strings.Contains(w.Body.String(), "YWFh") {
		t.Fatal("keys missing")
	}
	if w := request("GET", "snapshot", "", true, false); !strings.Contains(w.Body.String(), `"enabled":false,"id":"startup"`) || !strings.Contains(w.Body.String(), `"enabled":true,"id":"fossil"`) {
		t.Fatalf("snapshot registrations: %s", w.Body.String())
	}
	for _, c := range []struct {
		body string
		csrf bool
		code int
		want string
	}{
		{`{"agent_id":"fossil"}`, false, 403, "csrf_invalid"},
		{`{"agent_id":"fossil"}`, true, 409, "agent_enabled"},
		{`{"agent_id":"startup"}`, true, 200, ""},
		{`{"agent_id":"issuer.principal"}`, true, 404, "agent_not_found"},
		{`{"agent_id":"nobody"}`, true, 404, "agent_not_found"},
		{`{}`, true, 400, "invalid_request"},
	} {
		if w := request("POST", "agent-delete", c.body, true, c.csrf); w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("delete %s: %d %s", c.body, w.Code, w.Body.String())
		}
	}
	if w := request("POST", "agent-state", `{"agent_id":"fossil","enabled":false}`, true, true); w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "agent-delete", `{"agent_id":"fossil"}`, true, true); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if w := request("GET", "snapshot", "", true, false); strings.Contains(w.Body.String(), `"id":"fossil"`) {
		t.Fatal("deleted agent still in snapshot")
	}

	// Service deletion shares the management lifecycle guards, but records a human actor.
	removableMaterial := config.ServiceConfig{ID: "removable", DisplayName: "Removable", Enabled: true, ServiceTokens: []config.Secret{"delete-fixture-token"}, CallbackOrigin: "https://service.example.test", ValidationCallbackToken: "fixture-callback"}
	if err := persistent.SaveService(t.Context(), removableMaterial, true, "operator", time.Now()); err != nil {
		t.Fatal(err)
	}
	registration, err := persistent.ServiceRegistration(t.Context(), removableMaterial.ID)
	if err != nil {
		t.Fatal(err)
	}
	deleteBody := func(revision int64) string {
		return `{"service_id":"removable","expected_revision":` + strconv.FormatInt(revision, 10) + `}`
	}
	for _, c := range []struct {
		body                string
		authenticated, csrf bool
		code                int
		want                string
	}{
		{deleteBody(registration.Revision), false, true, 401, "authentication_required"},
		{deleteBody(registration.Revision), true, false, 403, "csrf_invalid"},
		{`{}`, true, true, 400, "invalid_request"},
		{`{"service_id":"removable","expected_revision":0}`, true, true, 400, "invalid_request"},
		{deleteBody(registration.Revision), true, true, 409, "service_enabled"},
		{`{"service_id":"missing","expected_revision":1}`, true, true, 404, "service_not_found"},
		{`{"service_id":"nebartva-manage","expected_revision":1}`, true, true, 409, "service_id_reserved"},
	} {
		w := request("POST", "service-delete", c.body, c.authenticated, c.csrf)
		if w.Code != c.code || !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("service delete boundary: %d %s", w.Code, w.Body.String())
		}
	}
	if w := request("POST", "service-state", `{"service_id":"removable","enabled":false}`, true, true); w.Code != 200 {
		t.Fatalf("disable service: %d %s", w.Code, w.Body.String())
	}
	if w := request("POST", "service-delete", deleteBody(registration.Revision), true, true); w.Code != 409 || !strings.Contains(w.Body.String(), "service_revision_conflict_or_archived") {
		t.Fatalf("stale delete: %d %s", w.Code, w.Body.String())
	}
	registration, err = persistent.ServiceRegistration(t.Context(), removableMaterial.ID)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Audit.ExcludedEventServices = []string{removableMaterial.ID}
	if w := request("POST", "service-delete", deleteBody(registration.Revision), true, true); w.Code != 409 || !strings.Contains(w.Body.String(), "service_still_referenced") {
		t.Fatalf("referenced delete: %d %s", w.Code, w.Body.String())
	}
	cfg.Audit.ExcludedEventServices = nil
	if w := request("POST", "service-delete", deleteBody(registration.Revision), true, true); w.Code != 200 {
		t.Fatalf("service delete: %d %s", w.Code, w.Body.String())
	}
	if w := request("GET", "snapshot", "", true, false); strings.Contains(w.Body.String(), `"id":"removable"`) {
		t.Fatal("deleted service still in snapshot")
	}
	deletionAudit, err := persistent.AuditHistory(t.Context(), store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "event", Values: []string{"service.deleted"}}}})
	if err != nil || len(deletionAudit.Items) != 1 || deletionAudit.Items[0]["actor_type"] != "human" || deletionAudit.Items[0]["actor_id"] != "human:operator" {
		t.Fatalf("human deletion audit: %#v %v", deletionAudit, err)
	}
	for _, query := range []string{"sort=bogus", "sort=capability", "direction=sideways", "limit=0", "limit=101", "limit=no", "decision=other", "decision_not=allow,other", "scope=other", "agent=", "agent=a,,b", "q=", "status=pending", "reason=x", "from=bad", "cursor=bad", "from=2026-09-09T00:00:00Z&until=2026-09-08T00:00:00Z"} {
		if w := request("GET", "authorizations?"+query, "", true, false); w.Code != 400 {
			t.Fatalf("invalid query %s: %d", query, w.Code)
		}
	}
	for _, query := range []string{"limit=0", "limit=101", "status=allow", "status_not=granted", "decision=allow", "kind=grant", "from=bad", "cursor=bad", "from=2026-09-09T00:00:00Z&until=2026-09-08T00:00:00Z"} {
		if w := request("GET", "requests?"+query, "", true, false); w.Code != 400 {
			t.Fatalf("invalid requests query %s: %d", query, w.Code)
		}
	}
	if w := request("GET", "authorizations?agent=fossil,other&agent_not=gone&decision_not=allow&q=no_matching&q=grant", "", true, false); w.Code != 200 {
		t.Fatalf("authorization list filters: %d %s", w.Code, w.Body.String())
	}
	if w := request("GET", "requests?status=approved,denied&status_not=denied&agent_not=x&kind=release&q=ssh", "", true, false); w.Code != 200 || !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Fatalf("requests history: %d %s", w.Code, w.Body.String())
	}
	service := `{"id":"almanac","create":true,"enabled":true,"display_name":"Almanac","callback_origin":"https://almanac.example.test","service_tokens":["synthetic-service-token-at-least-32-characters"],"callback_token":"synthetic-callback-token-at-least-32-characters"}`
	if w := request("POST", "registrations/service", service, true, true); w.Code != 200 {
		t.Fatalf("service save: %d %s", w.Code, w.Body.String())
	}
	for _, invalid := range []string{"", "http://almanac.example.test", "https://almanac.example.test/", "https://almanac.example.test/validate", "https://almanac.example.test?x=1", "https://user:secret@almanac.example.test", "https://almanac.example.test#fragment", "https://Almanac.Example.Test", "https://almanac.example.test:443", "https://"} {
		body := `{"id":"almanac","create":false,"enabled":true,"display_name":"Almanac","callback_origin":` + strconv.Quote(invalid) + `}`
		if w := request("POST", "registrations/service", body, true, true); w.Code != 409 {
			t.Fatalf("invalid callback_origin %q accepted: %d", invalid, w.Code)
		}
	}
	// Callback URLs are derived; a client can no longer supply its own.
	for _, field := range []string{"validation_url", "revocation_url"} {
		body := `{"id":"almanac","create":false,"enabled":true,"display_name":"Almanac","callback_origin":"https://almanac.example.test","` + field + `":"https://almanac.example.test/custom"}`
		if w := request("POST", "registrations/service", body, true, true); w.Code != 400 {
			t.Fatalf("%s accepted: %d %s", field, w.Code, w.Body.String())
		}
	}
	// Two registrations may share one origin.
	shared := `{"id":"almanac-reviewer","create":true,"enabled":true,"display_name":"Almanac reviewer","callback_origin":"https://almanac.example.test:8443","service_tokens":["synthetic-service-token-reviewer-at-least-32"],"callback_token":"synthetic-callback-token-reviewer-at-least-32"}`
	if w := request("POST", "registrations/service", shared, true, true); w.Code != 200 {
		t.Fatalf("shared origin save: %d %s", w.Code, w.Body.String())
	}
	moved := `{"id":"almanac-reviewer","create":false,"enabled":true,"display_name":"Almanac reviewer","callback_origin":"https://almanac.example.test"}`
	if w := request("POST", "registrations/service", moved, true, true); w.Code != 200 {
		t.Fatalf("shared origin edit: %d %s", w.Code, w.Body.String())
	}
	material, err := persistent.ServiceMaterial(t.Context(), "almanac-reviewer")
	if err != nil || material.CallbackOrigin != "https://almanac.example.test" || material.ValidationCallbackToken.Value() != "synthetic-callback-token-reviewer-at-least-32" {
		t.Fatalf("saved material callback_origin=%q err=%v", material.CallbackOrigin, err)
	}
	// Dashboard material survives a restart-time bootstrap merge.
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	snapshot := request("GET", "snapshot", "", true, false).Body.String()
	for _, want := range []string{`"callback_origin":"https://almanac.example.test"`, `"validation_url":"https://almanac.example.test/.well-known/nebartva/validate"`, `"revocation_url":"https://almanac.example.test/.well-known/nebartva/revocations"`} {
		if !strings.Contains(snapshot, want) {
			t.Fatalf("snapshot missing %s: %s", want, snapshot)
		}
	}
	for _, path := range []string{"snapshot", "authorizations", "requests"} {
		w := request("GET", path, "", true, false)
		if w.Code != 200 {
			t.Fatalf("%s: %d", path, w.Code)
		}
		if strings.Contains(w.Body.String(), "synthetic-service-token") || strings.Contains(w.Body.String(), "synthetic-callback-token") {
			t.Fatal("credential leaked")
		}
		var decoded any
		if json.Unmarshal(w.Body.Bytes(), &decoded) != nil {
			t.Fatal("invalid JSON")
		}
	}
}
