package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

func newManagementMCP(t *testing.T) *attestedMCP {
	m := newAttestedMCP(t)
	if err := m.persistent.EnsureManagementService(t.Context(), "https://nebartva.example.test", time.Now()); err != nil {
		t.Fatal(err)
	}
	return m
}
func (m *attestedMCP) managementGrant(capability string) domain.Grant {
	m.t.Helper()
	now := time.Now().UTC()
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	service, err := m.persistent.Service(m.t.Context(), domain.ManagementServiceID)
	if err != nil {
		m.t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: identity.Fingerprint(m.server.config.FingerprintKey(), "agent-a-session")}
	validation := authority.ValidateManagementCapability(domain.ValidationRequest{Type: capability, Payload: json.RawMessage(`{}`), Requested: option})
	request, _, err := m.persistent.CreateRequest(m.t.Context(), store.CreateRequestParams{Principal: principal, Service: service, Origin: "agent", Channel: domain.Channel{Adapter: "operator", Target: "ui"}, Input: domain.GrantRequestInput{Purpose: "Management test", ServiceID: domain.ManagementServiceID, Type: capability}, RawPayload: []byte(`{}`), Requested: option, CanonicalPayload: []byte(`{}`), Validation: validation, DecisionNonce: "approve", Now: now, LifetimeSeconds: 3600})
	if err != nil {
		m.t.Fatal(err)
	}
	_, grant, err := m.persistent.Decide(m.t.Context(), request.ID, "approve", "human-approver", option, true, now)
	if err != nil || grant == nil {
		m.t.Fatalf("grant %v %v", grant, err)
	}
	return *grant
}
func managementCall(name string, args any) string {
	raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
	return string(raw)
}
func (m *attestedMCP) managementToken(body string) string {
	binding := nebartvamint.NewBinding("POST", "/mcp/manage", "application/json", "", []byte(body))
	return m.attest(domain.ManagementServiceID, m.local(nil), binding)
}
func (m *attestedMCP) manageCall(body, token string, extra map[string]string) (map[string]any, bool) {
	m.t.Helper()
	r := httptest.NewRequest("POST", "/mcp/manage", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if token != "" {
		r.Header.Set(requestattestation.RequestHeader, token)
	}
	for k, v := range extra {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	m.server.PublicHandler().ServeHTTP(w, r)
	var envelope struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &envelope); err != nil || len(envelope.Result.Content) != 1 {
		m.t.Fatalf("management response %s %v", w.Body.String(), err)
	}
	var result map[string]any
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &result); err != nil {
		m.t.Fatal(err)
	}
	return result, envelope.Result.IsError
}
func (m *attestedMCP) manage(name string, args any) (map[string]any, bool) {
	body := managementCall(name, args)
	return m.manageCall(body, m.managementToken(body), nil)
}

func TestManagementAccessIsSeparateAndCapabilitiesDoNotImplyEachOther(t *testing.T) {
	m := newManagementMCP(t)
	body := managementCall("list_services", map[string]any{})
	if result, failed := m.manageCall(body, "", map[string]string{"Agent-Session": "anything", "X-Auth-Kind": "human", "X-Auth-Subject": "operator", "X-Auth-Groups": "admins"}); !failed || result["error"] != "request_attestation_invalid" {
		t.Fatalf("unsigned management: %v", result)
	}
	result, failed := m.manageCall(body, m.managementToken(body), nil)
	if !failed || result["error"] != "nebartva_grant_required" || result["service"] != domain.ManagementServiceID || result["type"] != authority.ManagementServicesRead {
		t.Fatalf("missing grant: %v", result)
	}
	m.managementGrant(authority.ManagementAuditRead)
	if result, failed := m.manage("list_services", map[string]any{}); !failed || result["error"] != "nebartva_grant_required" {
		t.Fatal("audit grant implied service read")
	}
	if result, failed := m.manage("read_audit_log", map[string]any{}); failed || result["items"] == nil {
		t.Fatalf("audit read: %v", result)
	}
	grant := m.managementGrant(authority.ManagementServicesRead)
	if result, failed := m.manage("list_services", map[string]any{}); failed || len(result["items"].([]any)) != 3 {
		t.Fatalf("service read: %v", result)
	}
	for _, name := range []string{"create_service", "update_service", "archive_service", "revoke_grants"} {
		if result, failed := m.manage(name, map[string]any{}); !failed || result["error"] != "nebartva_grant_required" {
			t.Fatalf("read grant authorized %s: %v", name, result)
		}
	}
	token := m.managementToken(body)
	if _, failed := m.manageCall(body, token, nil); failed {
		t.Fatal("first read failed")
	}
	if result, failed := m.manageCall(body, token, nil); !failed || result["error"] != "request_replayed" {
		t.Fatalf("replay executed: %v", result)
	}
	if err := m.authority.Revoke(m.t.Context(), grant.ID, "human", "operator", "test"); err != nil {
		t.Fatal(err)
	}
	if result, failed := m.manage("list_services", map[string]any{}); !failed || result["error"] != "nebartva_grant_required" {
		t.Fatal("revoked grant still admitted new request")
	}
	// The grant audience and management audience do not interchange.
	wrong := m.attest(requestattestation.AuthorityServiceID, m.local(nil), nebartvamint.NewBinding("POST", "/mcp/manage", "application/json", "", []byte(body)))
	if result, failed := m.manageCall(body, wrong, nil); !failed || result["error"] != "request_attestation_invalid" {
		t.Fatalf("wrong audience admitted: %v", result)
	}
	if result, failed := m.manageCall(body, m.managementToken(body), map[string]string{"Authorization": "Bearer service-token"}); !failed || result["error"] != "request_attestation_invalid" {
		t.Fatal("conflicting credential admitted")
	}
	regular := managementCall("create_service", map[string]any{})
	r := httptest.NewRequest("POST", "/mcp", strings.NewReader(regular))
	w := httptest.NewRecorder()
	m.server.PublicHandler().ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), "Method not found") {
		t.Fatal("management tool leaked to grant MCP")
	}
}

func TestManagementServiceCRUDUsesWriteOnlyCredentialsAndRevisionChecks(t *testing.T) {
	m := newManagementMCP(t)
	m.managementGrant(authority.ManagementServicesCreate)
	for _, legacy := range []map[string]any{
		{"id": "legacy", "display_name": "Legacy", "validation_url": "https://legacy.example/validate"},
		{"id": "legacy", "display_name": "Legacy", "callback_origin": "https://legacy.example", "revocation_url": "https://legacy.example/revoked"},
	} {
		if result, failed := m.manage("create_service", legacy); !failed || result["error"] != "invalid_arguments" {
			t.Fatalf("client-chosen callback URL accepted: %v", result)
		}
	}
	for _, origin := range []string{"https://new.example/validate", "http://new.example", "https://new.example/"} {
		if result, failed := m.manage("create_service", map[string]any{"id": "new", "display_name": "New", "callback_origin": origin}); !failed || result["error"] != "invalid_callback_origin" {
			t.Fatalf("invalid origin %q: %v", origin, result)
		}
	}
	input := map[string]any{"id": "new", "display_name": "New", "callback_origin": "https://new.example"}
	created, failed := m.manage("create_service", input)
	if failed {
		t.Fatalf("create: %v", created)
	}
	credentials := created["generated_credentials"].(map[string]any)
	if len(credentials["service_token"].(string)) < 32 || len(credentials["callback_token"].(string)) < 32 {
		t.Fatal("generated credentials missing")
	}
	if result, failed := m.manage("get_service", map[string]any{"id": "new"}); !failed || result["type"] != authority.ManagementServicesRead {
		t.Fatal("create grant implied read")
	}
	m.managementGrant(authority.ManagementServicesRead)
	m.managementGrant(authority.ManagementServicesManage)
	view, failed := m.manage("get_service", map[string]any{"id": "new"})
	if failed {
		t.Fatalf("get: %v", view)
	}
	raw, _ := json.Marshal(view)
	for _, credential := range credentials {
		if strings.Contains(string(raw), credential.(string)) {
			t.Fatal("read leaked credential")
		}
	}
	if view["callback_origin"] != "https://new.example" || view["validation_url"] != "https://new.example/.well-known/nebartva/validate" || view["revocation_url"] != "https://new.example/.well-known/nebartva/revocations" {
		t.Fatalf("derived callbacks: %v", view)
	}
	revision := view["revision"].(float64)
	if result, failed := m.manage("update_service", map[string]any{"id": "new", "expected_revision": revision, "display_name": "Updated"}); failed {
		t.Fatalf("update: %v", result)
	}
	if listed, failed := m.manage("list_services", map[string]any{"filters": map[string]any{"service": []string{"new"}}}); failed || !strings.Contains(fmt.Sprint(listed["items"]), "callback_origin:https://new.example") || !strings.Contains(fmt.Sprint(listed["items"]), "revocation_url:https://new.example/.well-known/nebartva/revocations") {
		t.Fatalf("list derived callbacks: %v", listed)
	}
	if result, failed := m.manage("update_service", map[string]any{"id": "new", "expected_revision": revision, "display_name": "Stale"}); !failed || result["error"] != "service_revision_conflict_or_archived" {
		t.Fatalf("stale edit: %v", result)
	}
	material, err := m.persistent.ServiceMaterial(m.t.Context(), "new")
	if err != nil || material.ServiceTokens[0].Value() != credentials["service_token"] || material.ValidationCallbackToken.Value() != credentials["callback_token"] || material.CallbackOrigin != "https://new.example" {
		t.Fatal("edit rotated omitted credentials or origin")
	}
	if result, failed := m.manage("archive_service", map[string]any{"id": "new", "expected_revision": revision + 1}); failed {
		t.Fatalf("archive: %v", result)
	}
	if result, failed := m.manage("enable_service", map[string]any{"id": "new", "expected_revision": revision + 2}); !failed || result["error"] != "service_revision_conflict_or_archived" {
		t.Fatalf("enable archived: %v", result)
	}
	if result, failed := m.manage("delete_service", map[string]any{"id": "new", "expected_revision": revision + 2}); failed {
		t.Fatalf("delete: %v", result)
	}
	page, err := m.authority.ManagementAudit(m.t.Context(), "audit", store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "actor", Values: []string{"agent-a"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) < 3 {
		t.Fatal("management changes missing from audit")
	}
	for _, item := range page.Items {
		if item["actor_type"] != "agent" {
			t.Fatal("management action attributed to human")
		}
		raw, _ := json.Marshal(item)
		for _, credential := range credentials {
			if strings.Contains(string(raw), credential.(string)) {
				t.Fatal("audit leaked credential")
			}
		}
	}
}

func TestManagementRelayedCallAndDiscovery(t *testing.T) {
	m := newManagementMCP(t)
	m.managementGrant(authority.ManagementServicesRead)
	body := managementCall("list_services", map[string]any{})
	original := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"method":"tools/call","params":{"name":"nebartvamanage__list_services","arguments":{}}}`))
	inbound := m.attest("ilekun", m.local(nil), original)
	observed := requestattestation.RequestBinding{Method: original.Method, PathQuery: original.PathQuery, Headers: original.Headers, BodySHA256: original.BodySHA256}
	result, err := m.authority.AuthenticateAttested(m.t.Context(), m.ilekun, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: inbound, Observed: observed})
	if err != nil || !result.Authenticated {
		t.Fatal("inbound not consumed")
	}
	now := time.Now().Unix()
	token, err := nebartvamint.RelayedAttestation(m.relayKey, nebartvamint.RelayedAttestationClaims{RelayID: "ilekun", ServiceID: domain.ManagementServiceID, Inbound: inbound, Request: nebartvamint.NewBinding("POST", "/mcp/manage", "application/json", "", []byte(body)), JTI: m.jti(), IssuedAt: now, ExpiresAt: now + 30})
	if err != nil {
		t.Fatal(err)
	}
	if result, failed := m.manageCall(body, token, nil); failed || result["items"] == nil {
		t.Fatalf("relayed manage: %v", result)
	}
	for _, method := range []string{"initialize", "tools/list"} {
		r := httptest.NewRequest("POST", "/mcp/manage", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`))
		w := httptest.NewRecorder()
		m.server.PublicHandler().ServeHTTP(w, r)
		if w.Code != 200 || strings.Contains(w.Body.String(), "service-token") || strings.Contains(w.Body.String(), "callback-token") {
			t.Fatalf("discovery: %s", w.Body.String())
		}
	}
}

func TestManagementValidationCallbackRequiresItsOwnCredential(t *testing.T) {
	m := newManagementMCP(t)
	material, err := m.persistent.ServiceMaterial(m.t.Context(), domain.ManagementServiceID)
	if err != nil {
		t.Fatal(err)
	}
	if material.CallbackOrigin != "https://nebartva.example.test" {
		t.Fatalf("management origin=%q", material.CallbackOrigin)
	}
	// The derived well-known callback is served on the service listener,
	// where the reverse proxy routes it.
	routes := []struct {
		path    string
		handler http.Handler
	}{
		{"/.well-known/nebartva/validate", m.server.ServiceHandler()},
	}
	// The retired /v1/management/grants/validate no longer reaches the
	// callback, even with its credential.
	{
		body := `{"agent_id":"agent-a","session_fingerprint":"session","type":"nebartva.audit.read","payload":{},"requested":{"scope":"agent","standing":true}}`
		r := httptest.NewRequest("POST", "/v1/management/grants/validate", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+material.ValidationCallbackToken.Value())
		w := httptest.NewRecorder()
		m.server.ServiceHandler().ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("retired management validation path status=%d body=%s", w.Code, w.Body.String())
		}
	}
	for _, route := range routes {
		for _, token := range []string{"", material.ServiceTokens[0].Value(), material.ValidationCallbackToken.Value()} {
			body := `{"agent_id":"agent-a","session_fingerprint":"session","type":"nebartva.audit.read","payload":{},"requested":{"scope":"agent","standing":true}}`
			r := httptest.NewRequest("POST", route.path, strings.NewReader(body))
			r.Header.Set("Content-Type", "application/json")
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			route.handler.ServeHTTP(w, r)
			var validation domain.ValidationResponse
			if (w.Code == 200) != (token == material.ValidationCallbackToken.Value()) || w.Code == 200 && (json.Unmarshal(w.Body.Bytes(), &validation) != nil || !validation.Valid) {
				t.Fatalf("%s callback role status=%d body=%s", route.path, w.Code, w.Body.String())
			}
		}
	}
	// Revocation pushes are authenticated, acknowledged, and ignored:
	// management authorization caches no grant state.
	for _, handler := range []http.Handler{m.server.ServiceHandler()} {
		for _, test := range []struct {
			token, body string
			status      int
		}{
			{"", `{"grant_id":"g","revoked_at":1,"reason":"r"}`, 401},
			{material.ServiceTokens[0].Value(), `{"grant_id":"g","revoked_at":1,"reason":"r"}`, 401},
			{material.ValidationCallbackToken.Value(), `{"grant_id":"g","revoked_at":1,"reason":"r"}`, 204},
			{material.ValidationCallbackToken.Value(), `{"grant_id":"g","unexpected":true}`, 400},
			{material.ValidationCallbackToken.Value(), `{"revoked_at":1}`, 400},
		} {
			r := httptest.NewRequest("POST", "/.well-known/nebartva/revocations", strings.NewReader(test.body))
			r.Header.Set("Content-Type", "application/json")
			if test.token != "" {
				r.Header.Set("Authorization", "Bearer "+test.token)
			}
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("revocation push %q status=%d want %d", test.body, w.Code, test.status)
			}
		}
	}
	// The public listener does not serve them: there the proxy would apply
	// operator sign-in, so they must never be routed to it.
	for _, path := range []string{"/.well-known/nebartva/validate", "/.well-known/nebartva/revocations"} {
		r := httptest.NewRequest("POST", path, strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+material.ValidationCallbackToken.Value())
		w := httptest.NewRecorder()
		m.server.PublicHandler().ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("public listener served %s: %d", path, w.Code)
		}
	}
	for _, input := range []domain.ValidationRequest{
		{Type: "nebartva.audit.read", Payload: json.RawMessage(`{"all":true}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}},
		{Type: "not-a-capability", Payload: json.RawMessage(`{}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}},
	} {
		if authority.ValidateManagementCapability(input).Valid {
			t.Fatal("bad management capability validated")
		}
	}
}

// MCP clients and Ilekun send params._meta on tools/call; it must reach
// authorization rather than fail as invalid params.
func TestManagementToolsCallAcceptsMeta(t *testing.T) {
	m := newManagementMCP(t)
	call := func(params map[string]any) string {
		raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})
		return string(raw)
	}
	body := call(map[string]any{"name": "list_services", "arguments": map[string]any{}, "_meta": map[string]any{"progressToken": "t"}})
	if result, failed := m.manageCall(body, m.managementToken(body), nil); !failed || result["error"] != "nebartva_grant_required" || result["type"] != authority.ManagementServicesRead {
		t.Fatalf("_meta did not reach authorization: %v", result)
	}
	m.managementGrant(authority.ManagementServicesRead)
	body = call(map[string]any{"name": "list_services", "arguments": map[string]any{}, "_meta": map[string]any{"progressToken": "u"}})
	if result, failed := m.manageCall(body, m.managementToken(body), nil); failed || result["items"] == nil {
		t.Fatalf("list_services with _meta: %v", result)
	}
	for _, params := range []map[string]any{
		{"name": "list_services", "arguments": map[string]any{}, "_meta": "x"},
		{"name": "list_services", "arguments": map[string]any{}, "extra": 1},
	} {
		body := call(params)
		r := httptest.NewRequest("POST", "/mcp/manage", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(requestattestation.RequestHeader, m.managementToken(body))
		w := httptest.NewRecorder()
		m.server.PublicHandler().ServeHTTP(w, r)
		if !strings.Contains(w.Body.String(), "-32602") {
			t.Fatalf("accepted %v: %s", params, w.Body.String())
		}
	}
}
