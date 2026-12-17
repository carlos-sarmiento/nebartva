package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// A failed webhook delivery leaves the request pending and visible in the
// operator inbox; maintenance retries it, and the operator decision is
// announced as approval.settled.
func TestWebhookApprovalRetriesFailedDeliveryAndAnnouncesDecision(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	var mu sync.Mutex
	failHook := true
	var events []channel.WebhookNotification
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case config.ValidationCallbackPath:
			var input domain.ValidationRequest
			if json.NewDecoder(request.Body).Decode(&input) != nil {
				t.Error("invalid validation request")
			}
			response.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(response).Encode(domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: input.Requested, Display: domain.Display{Title: "Canary read", Summary: "Read fixed status"}})
		case "/hook":
			mu.Lock()
			defer mu.Unlock()
			if failHook {
				response.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			var notification channel.WebhookNotification
			if json.NewDecoder(request.Body).Decode(&notification) != nil {
				t.Error("invalid webhook body")
			}
			events = append(events, notification)
			response.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected path %s", request.URL.Path)
		}
	}))
	defer server.Close()
	previousTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previousTransport }()

	agentPublic, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Server:   config.ServerConfig{PublicOrigin: "https://nebartva.example.test"},
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(24 * time.Hour), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(agentPublic)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"service-token-with-at-least-thirty-two-bytes"}, CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)}},
		Channels: config.ChannelConfig{Webhooks: []config.WebhookConfig{{ID: "pager", URL: server.URL + "/hook", SigningSecret: "webhook-signing-secret-with-at-least-32-bytes"}}},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	now := time.Now().UTC().Truncate(time.Second)
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	webhook, err := channel.NewWebhook(cfg.Channels.Webhooks, cfg.Server.Origin())
	if err != nil {
		t.Fatal(err)
	}
	grantAuthority := New(cfg, persistent, channel.NewOperator(), webhook)
	grantAuthority.now = func() time.Time { return now }
	standing := true
	input := domain.GrantRequestInput{Purpose: "Canary E2E", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeAgent, Standing: &standing}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}

	if _, err := grantAuthority.RequestGrant(t.Context(), principal, domain.Channel{Adapter: "webhook", Target: "unknown"}, input, "agent", nil); err == nil || err.Error() != "approval_channel_required" {
		t.Fatalf("unconfigured webhook target accepted: %v", err)
	}

	result, err := grantAuthority.RequestGrant(t.Context(), principal, domain.Channel{Adapter: "webhook", Target: "pager"}, input, "agent", nil)
	if err != nil || result.State != "pending" || result.NotificationState != "failed" {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	snapshot, err := grantAuthority.OperatorSnapshot(t.Context())
	if err != nil || len(snapshot.PendingRequests) != 1 || snapshot.PendingRequests[0]["id"] != result.RequestID {
		t.Fatalf("failed delivery is not in the operator inbox: %#v err=%v", snapshot.PendingRequests, err)
	}
	mu.Lock()
	failHook = false
	mu.Unlock()
	now = now.Add(31 * time.Second)
	grantAuthority.RunMaintenance(t.Context())
	retried, err := persistent.Request(t.Context(), result.RequestID)
	if err != nil || retried.NotificationState != "delivered" || retried.MessageReference != result.RequestID+":requested" {
		t.Fatalf("retried request=%#v err=%v", retried, err)
	}
	if len(events) != 1 || events[0].Event != channel.WebhookEventApprovalRequested || events[0].Request.ID != result.RequestID {
		t.Fatalf("events=%#v", events)
	}
	snapshot, err = grantAuthority.OperatorSnapshot(t.Context())
	if err != nil || len(snapshot.PendingRequests) != 1 {
		t.Fatalf("snapshot=%#v err=%v", snapshot.PendingRequests, err)
	}
	nonce, _ := snapshot.PendingRequests[0]["decision_nonce"].(string)
	if err := grantAuthority.OperatorDecide(t.Context(), result.RequestID, nonce, "operator", 0, true, false); err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[1].Event != channel.WebhookEventApprovalSettled || events[1].Decision == nil || events[1].Decision.State != "approved" {
		t.Fatalf("decision not announced: %#v", events)
	}
	if err := grantAuthority.HandleInteraction(t.Context(), "webhook", []byte(`{}`)); err == nil {
		t.Fatal("webhook interaction accepted")
	}
}
