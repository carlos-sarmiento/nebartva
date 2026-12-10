package httpapi

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestServiceRequestStatusBoundaryAndLifecycle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	public, private, _ := ed25519.GenerateKey(nil)
	fingerprintKey := []byte(strings.Repeat("f", 32))
	serviceToken := strings.Repeat("s", 32)
	otherToken := strings.Repeat("o", 32)
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString(fingerprintKey))},
		Agents: []config.AgentConfig{
			{ID: "agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}},
			{ID: "other-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}},
		},
		Services: []config.ServiceConfig{
			{ID: "browser", DisplayName: "Browser", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: "https://browser.test", ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))},
			{ID: "other", DisplayName: "Other", Enabled: true, ServiceTokens: []config.Secret{config.Secret(otherToken)}, CallbackOrigin: "https://other.test", ValidationCallbackToken: config.Secret(strings.Repeat("d", 32))},
		},
	}
	root := t.TempDir()
	persistent, err := store.Open(t.Context(), root)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	grantAuthority := authority.New(cfg, persistent)
	server, err := New(cfg, grantAuthority)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(agent, session string) string {
		token, err := identity.Sign(private, identity.Claims{AgentID: agent, SessionID: session, IssuedAt: now.Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	token := sign("agent", "session")
	principal, err := grantAuthority.VerifyAgent(token)
	if err != nil {
		t.Fatal(err)
	}
	ttl := int64(60)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	payload := json.RawMessage(`{"resource":"browser"}`)
	seed := func(lifetime time.Duration) domain.Request {
		requestNow := now
		lifetimeSeconds := int64(lifetime / time.Second)
		if lifetimeSeconds < 0 {
			requestNow = now.Add(-2 * time.Second)
			lifetimeSeconds = 1
		}
		request, _, err := persistent.CreateRequest(t.Context(), store.CreateRequestParams{
			Principal: principal, Service: domain.Service{ID: "browser"}, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "private-channel"},
			Input:      domain.GrantRequestInput{Purpose: "Private reason", Type: "browser.control", Payload: payload, Scope: domain.ScopeSession, TTLSeconds: &ttl},
			RawPayload: payload, CanonicalPayload: payload, Requested: option,
			Validation:    domain.ValidationResponse{Valid: true, CanonicalType: "browser.control", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Browser", Summary: "Private resource"}},
			DecisionNonce: "decision", Now: requestNow, LifetimeSeconds: lifetimeSeconds,
		})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	request := seed(time.Minute)
	get := func(id, serviceCredential, agentToken string, public bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/grant-requests/"+id, nil)
		req.Header.Set("Authorization", "Bearer "+serviceCredential)
		req.Header.Set("Agent-Session", agentToken)
		response := httptest.NewRecorder()
		handler := server.ServiceHandler()
		if public {
			handler = server.PublicHandler()
		}
		handler.ServeHTTP(response, req)
		return response
	}
	for _, test := range []struct {
		name, id, credential, identity string
		code                           int
	}{
		{"owner", request.ID, serviceToken, token, 200},
		{"wrong service", request.ID, otherToken, token, 404},
		{"wrong session", request.ID, serviceToken, sign("agent", "other-session"), 404},
		{"wrong agent", request.ID, serviceToken, sign("other-agent", "session"), 404},
		{"missing", "missing", serviceToken, token, 404},
		{"invalid service token", request.ID, "invalid", token, 401},
		{"missing identity", request.ID, serviceToken, "", 401},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := get(test.id, test.credential, test.identity, false)
			if response.Code != test.code {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("status may be cached")
			}
		})
	}
	if response := get(request.ID, serviceToken, token, true); response.Code != 404 {
		t.Fatalf("status route exposed publicly: %d", response.Code)
	}
	readState := func(id, expected string) {
		response := get(id, serviceToken, token, false)
		var result map[string]any
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &result) != nil {
			t.Fatalf("response=%s", response.Body.String())
		}
		if result["state"] != expected || result["request_id"] != id || len(result) != 3 {
			t.Fatalf("unexpected status data: %#v", result)
		}
		for _, secret := range []string{"Private", "private-channel", "session_fingerprint", "canonical_payload", serviceToken, token} {
			if strings.Contains(response.Body.String(), secret) {
				t.Fatal("status leaked request metadata")
			}
		}
	}
	readState(request.ID, "pending")
	if _, _, err := persistent.Decide(t.Context(), request.ID, "decision", "human", option, false, now); err != nil {
		t.Fatal(err)
	}
	readState(request.ID, "denied")
	request = seed(time.Minute)
	_, grant, err := persistent.Decide(t.Context(), request.ID, "decision", "human", option, true, now)
	if err != nil {
		t.Fatal(err)
	}
	readState(request.ID, "approved")
	release := func(grantID, serviceCredential, agentToken string, public bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/grants/"+grantID+"/release", nil)
		req.Header.Set("Authorization", "Bearer "+serviceCredential)
		req.Header.Set("Agent-Session", agentToken)
		response := httptest.NewRecorder()
		handler := server.ServiceHandler()
		if public {
			handler = server.PublicHandler()
		}
		handler.ServeHTTP(response, req)
		return response
	}
	if response := release(grant.ID, otherToken, token, false); response.Code != http.StatusNotFound {
		t.Fatalf("wrong service released grant: %d", response.Code)
	}
	if response := release(grant.ID, serviceToken, sign("agent", "other-session"), false); response.Code != http.StatusNotFound {
		t.Fatalf("wrong session released grant: %d", response.Code)
	}
	if response := release(grant.ID, serviceToken, token, true); response.Code != http.StatusNotFound {
		t.Fatalf("release route exposed publicly: %d", response.Code)
	}
	var releaseRequestID string
	for range 2 {
		response := release(grant.ID, serviceToken, token, false)
		var result authority.ReleaseResult
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil || result.Released || !result.Pending || result.RequestID == "" {
			t.Fatalf("release failed: %d %s", response.Code, response.Body.String())
		}
		if releaseRequestID != "" && result.RequestID != releaseRequestID {
			t.Fatalf("duplicate release created a new request: %s != %s", result.RequestID, releaseRequestID)
		}
		releaseRequestID = result.RequestID
	}
	if status, err := persistent.ServiceGrantStatus(t.Context(), grant.ID, grant.ServiceID, now); err != nil || !status.Active || status.RevokedAt != nil {
		t.Fatalf("pending release revoked grant: %#v err=%v", status, err)
	}
	expired := seed(-time.Second)
	readState(expired.ID, "expired")
	// Reads project deadline expiry without settling or writing the request.
	stored, err := persistent.Request(t.Context(), expired.ID)
	if err != nil || stored.Status != "pending" {
		t.Fatalf("status read mutated request: %s %v", stored.Status, err)
	}
	cancelled := seed(time.Minute)
	// Seed the supported cancellation state without adding a cancellation API.
	// Wait for the write lock like the store's own connections.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(root, "nebartva.db")+"?_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "UPDATE requests SET status='cancelled' WHERE id=?", cancelled.ID); err != nil {
		t.Fatal(err)
	}
	readState(cancelled.ID, "cancelled")
	if err := persistent.Close(); err != nil {
		t.Fatal(err)
	}
	// Closed storage must fail closed, not report a missing or approved request.
	if response := get(request.ID, serviceToken, token, false); response.Code != 401 && response.Code != 503 {
		t.Fatalf("storage failure status=%d", response.Code)
	}
}
