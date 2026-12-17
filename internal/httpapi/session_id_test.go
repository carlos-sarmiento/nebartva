package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// include_session_id from a service whose registration does not permit it is
// answered 400 with a specific reason; once permitted, the attestation it
// did not consume authenticates and the principal carries the session ID.
func TestIncludeSessionIDHTTPAnswers(t *testing.T) {
	m := newAttestedMCP(t)
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	binding := nebartvamint.NewBinding(http.MethodPost, "/mcp", "application/json", "", body)
	token := m.attest("inventory", m.local(nil), binding)
	post := func(path string, request any) (int, map[string]any) {
		t.Helper()
		encoded, _ := json.Marshal(request)
		httpRequest := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(encoded))
		httpRequest.Header.Set("Authorization", "Bearer inventory-service-token-at-least-32-bytes")
		httpRequest.Header.Set("Content-Type", "application/json")
		out := httptest.NewRecorder()
		m.server.ServiceHandler().ServeHTTP(out, httpRequest)
		var answer map[string]any
		if err := json.Unmarshal(out.Body.Bytes(), &answer); err != nil {
			t.Fatalf("%s: %d %s", path, out.Code, out.Body.String())
		}
		return out.Code, answer
	}
	observedRequest := requestattestation.RequestBinding{Method: binding.Method, PathQuery: binding.PathQuery, Headers: binding.Headers, BodySHA256: binding.BodySHA256, IdempotencyKey: binding.IdempotencyKey}
	authentication := requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observedRequest, IncludePrincipal: true, IncludeSessionID: true}
	if status, answer := post("/v1/request-authenticate", authentication); status != http.StatusBadRequest || answer["reason"] != requestattestation.SessionIDNotPermittedReason || answer["authenticated"] != false || answer["retry"] != false || answer["version"] != requestattestation.AuthenticationVersion {
		t.Fatalf("authenticate refusal: %d %#v", status, answer)
	}
	authorization := requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observedRequest, Capability: requestattestation.Capability{Type: "inventory.access", Payload: json.RawMessage(`{"resource":"inventory"}`)}, IncludePrincipal: true, IncludeSessionID: true}
	if status, answer := post("/v1/request-authorize", authorization); status != http.StatusBadRequest || answer["reason"] != requestattestation.SessionIDNotPermittedReason || answer["allowed"] != false || answer["retry"] != false || answer["version"] != requestattestation.AuthorizationVersion {
		t.Fatalf("authorize refusal: %d %#v", status, answer)
	}
	authorization.IncludePrincipal = false
	if status, answer := post("/v1/request-authorize", authorization); status != http.StatusBadRequest || answer["reason"] != requestattestation.SessionIDRequiresPrincipalReason {
		t.Fatalf("authorize without principal: %d %#v", status, answer)
	}
	registration, err := m.authority.ManagedService(t.Context(), "inventory")
	if err != nil {
		t.Fatal(err)
	}
	permit := true
	if err := m.authority.SaveRegistration(t.Context(), "service", authority.RegistrationInput{ID: "inventory", Enabled: true, DisplayName: registration.DisplayName, CallbackOrigin: registration.CallbackOrigin, ExposeSessionID: &permit}, "operator"); err != nil {
		t.Fatal(err)
	}
	status, answer := post("/v1/request-authenticate", authentication)
	principal, _ := answer["principal"].(map[string]any)
	if status != http.StatusOK || answer["authenticated"] != true || principal["session_id"] != "agent-a-session" || principal["agent_id"] != "agent-a" {
		t.Fatalf("permitted authentication: %d %#v", status, answer)
	}
}
