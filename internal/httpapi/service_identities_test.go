package httpapi

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// A service enrolls its identity with its token alone, then requests and
// reads a standing grant with token plus attestation, all over HTTP.
func TestServiceIdentityHTTPFlow(t *testing.T) {
	ctx := t.Context()
	validation := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		var input domain.ValidationRequest
		if json.NewDecoder(request.Body).Decode(&input) != nil {
			http.Error(response, "invalid", http.StatusBadRequest)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(domain.ValidationResponse{Valid: true, CanonicalType: input.Type, CanonicalPayload: input.Payload, RequestedOption: input.Requested, Display: domain.Display{Title: "Test", Summary: "Test capability"}})
	}))
	t.Cleanup(validation.Close)
	previous := http.DefaultTransport
	http.DefaultTransport = validation.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previous })

	secret := func(name string) config.Secret { return config.Secret(name + "-token-of-at-least-32-characters") }
	cfg := &config.Config{
		Identity:           config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))},
		Requests:           config.RequestConfig{Lifetime: 86400 * 1e9, MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		RequestAttestation: &config.RequestAttestationConfig{FutureClockSkew: 5 * 1e9, ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("replay-fingerprint-key-32-bytes!")))},
		Services: []config.ServiceConfig{
			{ID: "notes", DisplayName: "Notes", Enabled: true, ServiceTokens: []config.Secret{secret("notes")}, CallbackOrigin: validation.URL, ValidationCallbackToken: secret("notes-callback")},
			{ID: "notifier", DisplayName: "Notifier", Enabled: true, ServiceTokens: []config.Secret{secret("notifier")}, CallbackOrigin: validation.URL, ValidationCallbackToken: secret("notifier-callback")},
		},
	}
	persistent, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, cfg, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	// As cmd/nebartva: the operator console is always an approval channel.
	server, err := New(cfg, authority.New(cfg, persistent, channel.NewOperator()))
	if err != nil {
		t.Fatal(err)
	}
	handler := server.ServiceHandler()
	seed := sha256.Sum256([]byte("notes http"))
	key, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	jti := 0
	send := func(method, path, token string, body []byte, sign bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, bytes.NewReader(body))
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		if sign {
			binding, err := requestattestation.NewBinding(method, path, request.Header, body, "")
			if err != nil {
				t.Fatal(err)
			}
			jti++
			now := time.Now().Unix()
			header, _ := json.Marshal(map[string]string{"alg": requestattestation.ServiceAlgorithm, "kid": requestattestation.ServiceKeyID(key.PublicKey()), "typ": requestattestation.ServiceAttestationType})
			payload, _ := json.Marshal(requestattestation.ServiceClaims{Version: requestattestation.ServiceAttestationVersion, IdentityID: "service.notes", ServiceID: requestattestation.AuthorityServiceID, Request: binding, JTI: strings.Repeat("j", 22) + string(rune('a'+jti)), IssuedAt: now, ExpiresAt: now + 30})
			input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
			signature, err := key.Sign(nil, []byte(input), nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set(requestattestation.RequestHeader, input+"."+base64.RawURLEncoding.EncodeToString(signature))
		}
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, request)
		if out.Header().Get("Cache-Control") != "no-store" && out.Code != http.StatusNotFound {
			t.Errorf("%s %s cached: %q", method, path, out.Header().Get("Cache-Control"))
		}
		return out
	}
	enroll, _ := json.Marshal(map[string]any{"public_keys": []string{base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())}})

	if out := send(http.MethodGet, "/v1/service-identity", secret("notes").Value(), nil, false); out.Code != http.StatusNotFound || !strings.Contains(out.Body.String(), "service_identity_not_enrolled") {
		t.Fatalf("before enroll: %d %s", out.Code, out.Body.String())
	}
	if out := send(http.MethodPut, "/v1/service-identity", "", enroll, false); out.Code != http.StatusUnauthorized {
		t.Fatalf("enroll without token: %d", out.Code)
	}
	if out := send(http.MethodPut, "/v1/service-identity", secret("notes").Value(), enroll, false); out.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", out.Code, out.Body.String())
	}
	if out := send(http.MethodPut, "/v1/service-identity", secret("notes").Value(), enroll, false); out.Code != http.StatusOK {
		t.Fatalf("re-enroll: %d %s", out.Code, out.Body.String())
	}
	if out := send(http.MethodGet, "/v1/service-identity", secret("notes").Value(), nil, false); out.Code != http.StatusOK || !strings.Contains(out.Body.String(), `"service.notes"`) {
		t.Fatalf("read: %d %s", out.Code, out.Body.String())
	}

	grant := []byte(`{"purpose":"reminders","service":"notifier","type":"notifier.access","payload":{"resource":"notifier"}}`)
	if out := send(http.MethodPost, "/v1/service-identity/grant-requests", secret("notes").Value(), grant, false); out.Code != http.StatusUnauthorized || !strings.Contains(out.Body.String(), "request_attestation_invalid") {
		t.Fatalf("unsigned: %d %s", out.Code, out.Body.String())
	}
	if out := send(http.MethodPost, "/v1/service-identity/grant-requests", secret("notifier").Value(), grant, true); out.Code != http.StatusForbidden || !strings.Contains(out.Body.String(), "service_identity_mismatch") {
		t.Fatalf("other service's token: %d %s", out.Code, out.Body.String())
	}
	timed := []byte(`{"purpose":"x","service":"notifier","type":"notifier.access","payload":{},"standing":false}`)
	if out := send(http.MethodPost, "/v1/service-identity/grant-requests", secret("notes").Value(), timed, true); out.Code != http.StatusUnprocessableEntity || !strings.Contains(out.Body.String(), "service_identity_standing_only") {
		t.Fatalf("timed: %d %s", out.Code, out.Body.String())
	}
	extra := []byte(`{"purpose":"x","service":"notifier","type":"notifier.access","payload":{},"surprise":1}`)
	if out := send(http.MethodPost, "/v1/service-identity/grant-requests", secret("notes").Value(), extra, true); out.Code != http.StatusBadRequest {
		t.Fatalf("unknown field: %d %s", out.Code, out.Body.String())
	}
	out := send(http.MethodPost, "/v1/service-identity/grant-requests", secret("notes").Value(), grant, true)
	if out.Code != http.StatusAccepted {
		t.Fatalf("grant request: %d %s", out.Code, out.Body.String())
	}
	var created struct {
		RequestID string `json:"request_id"`
		State     string `json:"state"`
	}
	if json.Unmarshal(out.Body.Bytes(), &created) != nil || created.RequestID == "" || created.State != "pending" {
		t.Fatalf("grant request body %s", out.Body.String())
	}
	status := send(http.MethodGet, "/v1/service-identity/grant-requests/"+created.RequestID, secret("notes").Value(), nil, true)
	if status.Code != http.StatusOK || !strings.Contains(status.Body.String(), `"state":"pending"`) {
		t.Fatalf("status: %d %s", status.Code, status.Body.String())
	}
	if missing := send(http.MethodGet, "/v1/service-identity/grant-requests/nope", secret("notes").Value(), nil, true); missing.Code != http.StatusNotFound {
		t.Fatalf("unknown request: %d %s", missing.Code, missing.Body.String())
	}
}
