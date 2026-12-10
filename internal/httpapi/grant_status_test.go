package httpapi

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestServiceGrantStatusBoundaryAndLifecycle(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	public, _, _ := ed25519.GenerateKey(nil)
	serviceToken := strings.Repeat("s", 32)
	otherToken := strings.Repeat("o", 32)
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))},
		Agents:   []config.AgentConfig{{ID: "agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{
			{ID: "axle", DisplayName: "Axle", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: "https://axle.test", ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))},
			{ID: "other", DisplayName: "Other", Enabled: true, ServiceTokens: []config.Secret{config.Secret(otherToken)}, CallbackOrigin: "https://other.test", ValidationCallbackToken: config.Secret(strings.Repeat("d", 32))},
		},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	server, err := New(cfg, authority.New(cfg, persistent))
	if err != nil {
		t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent", SessionFingerprint: "session"}
	seeded := 0
	// seed approves a grant whose TTL is relative to decidedAt; ttl nil is standing.
	seed := func(serviceID string, ttl *int64, decidedAt time.Time) string {
		t.Helper()
		seeded++
		payload := json.RawMessage(fmt.Sprintf(`{"device":"usb-%d"}`, seeded))
		option := domain.Option{Scope: domain.ScopeAgent, Standing: ttl == nil, TTLSeconds: ttl}
		request, _, err := persistent.CreateRequest(t.Context(), store.CreateRequestParams{
			Principal: principal, Service: domain.Service{ID: serviceID}, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "private-channel"},
			Input:      domain.GrantRequestInput{Purpose: "Private reason", Type: "usb.lend", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: ttl, Standing: &option.Standing},
			RawPayload: payload, Requested: option, CanonicalPayload: payload, DecisionNonce: "decision", Now: decidedAt, LifetimeSeconds: 3600,
			Validation: domain.ValidationResponse{Valid: true, CanonicalType: "usb.lend", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "USB", Summary: "Private resource"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, grant, err := persistent.Decide(t.Context(), request.ID, "decision", "human", option, true, decidedAt)
		if err != nil || grant == nil {
			t.Fatalf("grant=%#v err=%v", grant, err)
		}
		return grant.ID
	}
	get := func(id, credential string, public bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/v1/grants/"+id, nil)
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		handler := server.ServiceHandler()
		if public {
			handler = server.PublicHandler()
		}
		handler.ServeHTTP(response, request)
		return response
	}
	hour := int64(3600)
	finite := seed("axle", &hour, now)
	standing := seed("axle", nil, now)
	expired := seed("axle", &hour, now.Add(-2*time.Hour))
	revoked := seed("axle", nil, now)
	foreign := seed("other", nil, now)
	if err := persistent.RevokeGrant(t.Context(), revoked, "human", "operator", "returned", now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name, id string
		want     string
	}{
		{"finite", finite, fmt.Sprintf(`{"grant_id":%q,"active":true,"expires_at":%d,"revoked_at":null}`, finite, now.Add(time.Hour).Unix())},
		{"standing", standing, fmt.Sprintf(`{"grant_id":%q,"active":true,"expires_at":null,"revoked_at":null}`, standing)},
		{"expired", expired, fmt.Sprintf(`{"grant_id":%q,"active":false,"expires_at":%d,"revoked_at":null}`, expired, now.Add(-time.Hour).Unix())},
		{"revoked", revoked, fmt.Sprintf(`{"grant_id":%q,"active":false,"expires_at":null,"revoked_at":%d}`, revoked, now.Unix())},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := get(test.id, serviceToken, false)
			if response.Code != http.StatusOK || strings.TrimSpace(response.Body.String()) != test.want {
				t.Fatalf("status=%d body=%s want %s", response.Code, response.Body.String(), test.want)
			}
			if response.Header().Get("Cache-Control") != "no-store" || response.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("headers=%v", response.Header())
			}
			var decoded domain.GrantStatus
			decoder := json.NewDecoder(response.Body)
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&decoded); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, test := range []struct {
		name, id, credential string
		code                 int
		reason               string
	}{
		{"other service's grant", foreign, serviceToken, 404, "grant_not_found"},
		{"owned grant via other service", finite, otherToken, 404, "grant_not_found"},
		{"missing", "missing", serviceToken, 404, "grant_not_found"},
		{"overlong", strings.Repeat("g", 129), serviceToken, 404, "grant_not_found"},
		{"invalid service token", finite, "invalid", 401, "service_token_invalid"},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := get(test.id, test.credential, false)
			if response.Code != test.code || !strings.Contains(response.Body.String(), `"code":"`+test.reason+`"`) || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
		})
	}
	if response := get(finite, serviceToken, true); response.Code != http.StatusNotFound {
		t.Fatalf("grant status exposed publicly: %d", response.Code)
	}
	// An empty ID never reaches the handler's owned-grant lookup.
	if response := get("", serviceToken, false); response.Code == http.StatusOK {
		t.Fatalf("empty grant id answered: %s", response.Body.String())
	}
	if err := persistent.Close(); err != nil {
		t.Fatal(err)
	}
	// Closed storage fails closed rather than reporting a grant as active.
	if response := get(finite, serviceToken, false); response.Code != 401 && response.Code != 503 {
		t.Fatalf("storage failure status=%d", response.Code)
	}
}
