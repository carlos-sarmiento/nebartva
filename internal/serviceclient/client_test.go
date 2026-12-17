package serviceclient

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestValidateRejectionDetailsAreAllowlisted(t *testing.T) {
	for _, test := range []struct {
		body    string
		code    string
		max     int64
		invalid bool
	}{
		{`{"valid":false,"rejection_code":"ttl_out_of_range","max_ttl_seconds":300}`, "ttl_out_of_range", 300, false},
		{`{"valid":false,"rejection_code":"scope_unsupported"}`, "scope_unsupported", 0, false},
		{`{"valid":false}`, "", 0, false},
		{`{"valid":false,"rejection_code":"secret-value"}`, "", 0, true},
		{`{"valid":false,"rejection_code":"ttl_out_of_range","max_ttl_seconds":0}`, "", 0, true},
		{`{"valid":false,"rejection_code":"scope_unsupported","max_ttl_seconds":300}`, "", 0, true},
	} {
		server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
			response.Header().Set("Content-Type", "application/json")
			_, _ = response.Write([]byte(test.body))
		}))
		cfg := &config.Config{Requests: config.RequestConfig{MaximumPayloadBytes: 1024, MaximumPayloadDepth: 8}, Services: []config.ServiceConfig{{ID: "canary", CallbackOrigin: server.URL, ValidationCallbackToken: "callback-token-with-at-least-thirty-two-bytes"}}}
		client := New(cfg)
		client.http = server.Client()
		_, _, err := client.Validate(t.Context(), domain.Service{ID: "canary", CallbackOrigin: server.URL}, domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "x", Payload: json.RawMessage(`{}`), Requested: domain.Option{Scope: domain.ScopeSession, TTLSeconds: int64Pointer(60)}})
		server.Close()
		if test.invalid {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("%s: %v", test.body, err)
			}
			continue
		}
		var rejected *RejectionError
		if !errors.As(err, &rejected) || !errors.Is(err, ErrRejected) || rejected.Code != test.code || rejected.MaxTTLSeconds != test.max {
			t.Fatalf("%s: %v", test.body, err)
		}
	}
}

func TestValidateUsesFixedAuthenticatedCallback(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/.well-known/nebartva/validate" || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+callbackToken {
			t.Fatalf("unexpected callback request path or authentication")
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(domain.ValidationResponse{
			Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`),
			AdditionalData:  json.RawMessage(`{"account":{"name":"Operations","risk_score":7}}`),
			RequestedOption: domain.Option{Scope: domain.ScopeAgent, Standing: true},
			ApprovalOptions: []domain.Option{{Label: "One hour", Scope: domain.ScopeAgent, TTLSeconds: int64Pointer(3600)}},
			Display:         domain.Display{Title: "Canary read", Summary: "Read fixed status"},
		})
	}))
	defer server.Close()
	cfg := &config.Config{Requests: config.RequestConfig{MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8}, Services: []config.ServiceConfig{{ID: "canary", CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)}}}
	client := New(cfg)
	client.http = server.Client()
	requested := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	validation, snapshot, err := client.Validate(t.Context(), domain.Service{ID: "canary", CallbackOrigin: server.URL}, domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Requested: requested})
	if err != nil {
		t.Fatal(err)
	}
	if validation.CanonicalType != "canary.read" || string(validation.AdditionalData) != `{"account":{"name":"Operations","risk_score":7}}` || len(snapshot) == 0 {
		t.Fatalf("invalid validation result: %#v", validation)
	}
	if !json.Valid(snapshot) || !bytes.Contains(snapshot, []byte(`"additional_data"`)) {
		t.Fatalf("additional data missing from validation snapshot: %s", snapshot)
	}
}

func TestValidateRejectsUnknownAndSecretMarkedFields(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"valid":true,"canonical_type":"x","canonical_payload":{},"requested_option":{"scope":"agent","standing":true},"approval_options":[],"display":{"title":"x","summary":"x","secret":"leak"}}`))
	}))
	defer server.Close()
	cfg := &config.Config{Requests: config.RequestConfig{MaximumPayloadBytes: 1024, MaximumPayloadDepth: 8, MaximumApprovalOptions: 8}, Services: []config.ServiceConfig{{ID: "canary", CallbackOrigin: server.URL, ValidationCallbackToken: "callback-token-with-at-least-thirty-two-bytes"}}}
	client := New(cfg)
	client.http = server.Client()
	_, _, err := client.Validate(t.Context(), domain.Service{ID: "canary", CallbackOrigin: server.URL}, domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "x", Payload: json.RawMessage(`{}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}})
	if err != ErrInvalid {
		t.Fatalf("error = %v", err)
	}
}

func TestValidateRejectsNoncanonicalAdditionalData(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"valid":true,"canonical_type":"x","canonical_payload":{},"additional_data":{"owner":"first","owner":"second"},"requested_option":{"scope":"agent","standing":true},"approval_options":[],"display":{"title":"x","summary":"x"}}`))
	}))
	defer server.Close()
	cfg := &config.Config{Requests: config.RequestConfig{MaximumPayloadBytes: 1024, MaximumPayloadDepth: 8, MaximumApprovalOptions: 8}, Services: []config.ServiceConfig{{ID: "canary", CallbackOrigin: server.URL, ValidationCallbackToken: "callback-token-with-at-least-thirty-two-bytes"}}}
	client := New(cfg)
	client.http = server.Client()
	_, _, err := client.Validate(t.Context(), domain.Service{ID: "canary", CallbackOrigin: server.URL}, domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "x", Payload: json.RawMessage(`{}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}})
	if err != ErrInvalid {
		t.Fatalf("error = %v", err)
	}
}

func int64Pointer(value int64) *int64 { return &value }

// The validation URL is always derived from the stored origin: material and
// the service row must agree on it, and a non-canonical origin is never
// called.
func TestValidateRequiresMatchingCanonicalOrigin(t *testing.T) {
	calls := 0
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		calls++
		response.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	request := domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "x", Payload: json.RawMessage(`{}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}}
	for _, test := range []struct{ material, row string }{
		{server.URL, "https://other.example.test"},
		{server.URL + "/grants", server.URL + "/grants"},
		{"http://" + server.Listener.Addr().String(), "http://" + server.Listener.Addr().String()},
	} {
		cfg := &config.Config{Requests: config.RequestConfig{MaximumPayloadBytes: 1024, MaximumPayloadDepth: 8, MaximumApprovalOptions: 8}, Services: []config.ServiceConfig{{ID: "canary", CallbackOrigin: test.material, ValidationCallbackToken: "callback-token-with-at-least-thirty-two-bytes"}}}
		client := New(cfg)
		client.http = server.Client()
		if _, _, err := client.Validate(t.Context(), domain.Service{ID: "canary", CallbackOrigin: test.row}, request); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("material=%q row=%q err=%v", test.material, test.row, err)
		}
	}
	if calls != 0 {
		t.Fatalf("invalid or mismatched origins were called %d times", calls)
	}
}
