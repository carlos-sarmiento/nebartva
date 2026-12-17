package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func decodeMCPText(t *testing.T, response *httptest.ResponseRecorder) (map[string]any, bool) {
	t.Helper()
	var envelope struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || len(envelope.Result.Content) != 1 {
		t.Fatalf("invalid MCP response: %s", response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &payload); err != nil {
		t.Fatalf("invalid MCP text payload: %s", response.Body.String())
	}
	return payload, envelope.Result.IsError
}

func TestValidationCallbackCanonicalizesExactEcho(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	service := &e2eService{validation: map[string]bool{tokenHash(callbackToken): true}}
	input := domain.ValidationRequest{
		AgentID:            "agent-a",
		SessionFingerprint: "fingerprint",
		Type:               capabilityType,
		Payload:            json.RawMessage(`{ "message" : "hello e2e" }`),
		Requested:          domain.Option{Scope: domain.ScopeAgent, Standing: true},
	}
	body, _ := json.Marshal(input)
	request := httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+callbackToken)
	response := httptest.NewRecorder()
	service.validate(response, request)
	var validation domain.ValidationResponse
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &validation) != nil || !validation.Valid {
		t.Fatalf("response=%s", response.Body.String())
	}
	if validation.CanonicalType != capabilityType || string(validation.CanonicalPayload) != `{"message":"hello e2e"}` {
		t.Fatalf("validation=%#v", validation)
	}

	input.Payload = json.RawMessage(`{"message":"hello e2e","extra":true}`)
	body, _ = json.Marshal(input)
	request = httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", bytes.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+callbackToken)
	response = httptest.NewRecorder()
	service.validate(response, request)
	_ = json.Unmarshal(response.Body.Bytes(), &validation)
	if validation.Valid {
		t.Fatal("payload with unknown field accepted")
	}
}

func TestMCPEchoUsesRequestAttestationAndFailsClosed(t *testing.T) {
	serviceToken := "service-token-with-at-least-thirty-two-bytes"
	rpc := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"e2e_echo","arguments":{"message":"hello e2e"}}}`)
	mode := "deny"
	principal := &requestattestation.VerifiedPrincipal{AgentID: "agent-a", RuntimeID: "agent-runtime", SessionFingerprint: "fingerprint"}
	authorityServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/request-authorize" || request.Header.Get("Authorization") != "Bearer "+serviceToken {
			t.Fatalf("unexpected authority request: %s", request.URL.Path)
		}
		var authorization requestattestation.AuthorizationRequest
		if decodeJSON(request, &authorization, 64*1024) != nil {
			t.Fatal("authorization request rejected")
		}
		if authorization.Attestation != "signed-request" || authorization.Observed.BodySHA256 != requestattestation.BodyDigest(rpc) || authorization.Capability.Type != capabilityType || string(authorization.Capability.Payload) != `{"message":"hello e2e"}` || authorization.Capability.Scope != domain.ScopeSession || !authorization.IncludePrincipal {
			t.Fatalf("authorization=%#v", authorization)
		}
		switch mode {
		case "deny":
			writeJSON(response, http.StatusOK, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "no_matching_grant"})
		case "allow":
			writeJSON(response, http.StatusOK, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true, GrantID: "grant-1", Scope: domain.ScopeAgent, CorrelationID: "correlation-1", Principal: principal})
		case "session-lease":
			expires := int64(1787883600)
			writeJSON(response, http.StatusOK, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true, GrantID: "grant-2", Scope: domain.ScopeSession, ExpiresAt: &expires, Principal: principal})
		case "allow-without-principal":
			writeJSON(response, http.StatusOK, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true, GrantID: "grant-1", Scope: domain.ScopeAgent})
		default:
			writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		}
	}))
	defer authorityServer.Close()
	service := &e2eService{config: e2eConfig{AuthorityURL: authorityServer.URL, ServiceToken: secret(serviceToken), Timeout: duration.Duration(5 * time.Second)}, http: authorityServer.Client()}
	invoke := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rpc))
		request.Header.Set(nebartvaclient.HeaderName, "signed-request")
		response := httptest.NewRecorder()
		service.mcp(response, request)
		return response
	}

	deniedPayload, deniedError := decodeMCPText(t, invoke())
	if !deniedError || deniedPayload["error"] != "no_matching_grant" {
		t.Fatalf("denied=%#v", deniedPayload)
	}
	mode = "allow"
	allowedPayload, allowedError := decodeMCPText(t, invoke())
	if allowedError || allowedPayload["value"] != "hello e2e" || allowedPayload["grant_id"] != "grant-1" || allowedPayload["agent_id"] != "agent-a" {
		t.Fatalf("allowed=%#v", allowedPayload)
	}
	mode = "session-lease"
	leasePayload, leaseError := decodeMCPText(t, invoke())
	if leaseError || leasePayload["value"] != "hello e2e" || leasePayload["grant_id"] != "grant-2" {
		t.Fatalf("session-scoped allow was vetoed: %#v", leasePayload)
	}
	mode = "allow-without-principal"
	if payload, isError := decodeMCPText(t, invoke()); !isError || payload["error"] != "authority_unavailable" {
		t.Fatalf("allow without principal=%#v", payload)
	}
	mode = "unavailable"
	unavailablePayload, unavailableError := decodeMCPText(t, invoke())
	if !unavailableError || unavailablePayload["error"] != "authority_unavailable" {
		t.Fatalf("unavailable=%#v", unavailablePayload)
	}
}

func TestMCPEchoRejectsInvalidArgumentsAndAttestation(t *testing.T) {
	service := &e2eService{}
	invalid := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"e2e_echo","arguments":{"message":" bad "}}}`)
	request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(invalid))
	response := httptest.NewRecorder()
	service.mcp(response, request)
	if !bytes.Contains(response.Body.Bytes(), []byte(`"code":-32602`)) {
		t.Fatalf("response=%s", response.Body.String())
	}

	valid := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"e2e_echo","arguments":{"message":"hello"}}}`)
	request = httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(valid))
	response = httptest.NewRecorder()
	service.mcp(response, request)
	payload, isError := decodeMCPText(t, response)
	if !isError || payload["error"] != "request_attestation_invalid" {
		t.Fatalf("payload=%#v", payload)
	}
}

// The service serves Nebartva's derived callbacks at their fixed well-known
// paths; revocation pushes are authenticated and acknowledged.
func TestServesWellKnownNebartvaCallbacks(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	handler := (&e2eService{validation: map[string]bool{tokenHash(callbackToken): true}}).handler()
	for _, test := range []struct {
		path, token string
		status      int
	}{
		{"/.well-known/nebartva/revocations", callbackToken, http.StatusNoContent},
		{"/.well-known/nebartva/revocations", "wrong-token-with-at-least-thirty-two-bytes", http.StatusUnauthorized},
		{"/.well-known/nebartva/validate", "wrong-token-with-at-least-thirty-two-bytes", http.StatusUnauthorized},
		{"/grants/validate", callbackToken, http.StatusNotFound},
	} {
		request := httptest.NewRequest(http.MethodPost, test.path, bytes.NewReader([]byte(`{"grant_id":"grant-1","revoked_at":1,"reason":"done"}`)))
		request.Header.Set("Authorization", "Bearer "+test.token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("%s status=%d want %d", test.path, response.Code, test.status)
		}
	}
}
