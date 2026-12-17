package authority

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

type fakeAdapter struct {
	published      domain.Request
	nonce          string
	interaction    channel.Interaction
	settled        string
	publishErrs    []error
	publishCount   int
	release        domain.GrantReleaseRequest
	releaseNonce   string
	releaseSettled int
}

func TestRequestGrantDistinguishesUnknownDisabledAndBrokenService(t *testing.T) {
	ctx := t.Context()
	cfg := &config.Config{
		Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Services: []config.ServiceConfig{
			{ID: "disabled", DisplayName: "Disabled", Enabled: false, CallbackOrigin: "https://example.test", ValidationCallbackToken: "callback-token"},
			{ID: "broken", DisplayName: "Broken", Enabled: true, CallbackOrigin: "https://127.0.0.1:1", ValidationCallbackToken: "callback-token"},
		},
	}
	persistent, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	grantAuthority := New(cfg, persistent, &fakeAdapter{})
	ttl := int64(60)
	for serviceID, want := range map[string]string{"unknown": "service_not_registered", "disabled": "service_unavailable", "broken": "service_unavailable"} {
		input := domain.GrantRequestInput{Purpose: "test", ServiceID: serviceID, Type: "example.read", Payload: json.RawMessage(`{}`), Scope: domain.ScopeSession, TTLSeconds: &ttl}
		_, err := grantAuthority.RequestGrant(ctx, identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "test"}, input, "agent", nil)
		if err == nil || err.Error() != want {
			t.Fatalf("service %s: got %v, want %s", serviceID, err, want)
		}
	}
	services, err := grantAuthority.ListAgentServices(ctx)
	if err != nil || len(services) != 2 || services[0].ID != "broken" || services[1].ID != "disabled" || !services[0].Enabled || services[1].Enabled {
		t.Fatalf("services=%#v error=%v", services, err)
	}
}

func (f *fakeAdapter) Name() string { return "ikat" }
func (f *fakeAdapter) Publish(_ context.Context, request domain.Request, nonce string) (string, error) {
	f.publishCount++
	f.published = request
	f.nonce = nonce
	if len(f.publishErrs) > 0 {
		err := f.publishErrs[0]
		f.publishErrs = f.publishErrs[1:]
		return "", err
	}
	return "message-1", nil
}
func (f *fakeAdapter) Settle(_ context.Context, _ domain.Request, state, _ string) error {
	f.settled = state
	return nil
}
func (f *fakeAdapter) PublishRelease(_ context.Context, request domain.GrantReleaseRequest, nonce string) (string, error) {
	f.release = request
	f.releaseNonce = nonce
	return "release-message-1", nil
}
func (f *fakeAdapter) SettleRelease(_ context.Context, _ domain.GrantReleaseRequest, state, _ string) error {
	f.releaseSettled++
	f.settled = state
	return nil
}
func (f *fakeAdapter) ParseInteraction(_ []byte) (channel.Interaction, error) {
	return f.interaction, nil
}

func TestStandingGrantWorksAcrossSessionsAndRevokesOnline(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	validationServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+callbackToken {
			t.Fatal("callback not authenticated")
		}
		var input domain.ValidationRequest
		if json.NewDecoder(request.Body).Decode(&input) != nil {
			t.Fatal("invalid validation request")
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: input.Requested, Display: domain.Display{Title: "Canary read", Summary: "Read fixed status"}})
	}))
	defer validationServer.Close()
	previousTransport := http.DefaultTransport
	http.DefaultTransport = validationServer.Client().Transport
	defer func() { http.DefaultTransport = previousTransport }()
	forgePublic, forgePrivate, _ := ed25519.GenerateKey(nil)
	oriPublic, _, _ := ed25519.GenerateKey(nil)
	serviceToken := "service-token-with-at-least-thirty-two-bytes"
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(24 * 60 * 60 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(forgePublic)}}, {ID: "agent-b", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(oriPublic)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: validationServer.URL, ValidationCallbackToken: config.Secret(callbackToken)}},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	now := time.Unix(1_787_880_000, 0).UTC()
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	adapter := &fakeAdapter{publishErrs: []error{errors.New("temporary Ikat outage")}}
	grantAuthority := New(cfg, persistent, adapter)
	grantAuthority.now = func() time.Time { return now }
	assertion, err := requestattestation.SignApprovalProof(forgePrivate, requestattestation.ApprovalProofClaims{
		Version: requestattestation.ApprovalProofVersion, AgentID: "agent-a", SessionID: "signed-session", RuntimeID: "openclaw",
		IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.ApprovalAudience,
		ApprovalChannel: &domain.Channel{Adapter: "ikat", Target: "signed-channel"},
	})
	if err != nil {
		t.Fatal(err)
	}
	verifiedPrincipal, verifiedChannel, err := grantAuthority.VerifyApprovalSession(assertion)
	if err != nil || verifiedPrincipal.AgentID != "agent-a" || verifiedChannel.Target != "signed-channel" {
		t.Fatalf("signed approval session: principal=%#v channel=%#v err=%v", verifiedPrincipal, verifiedChannel, err)
	}
	withoutChannel, err := requestattestation.SignApprovalProof(forgePrivate, requestattestation.ApprovalProofClaims{
		Version: requestattestation.ApprovalProofVersion, AgentID: "agent-a", SessionID: "signed-session", RuntimeID: "openclaw",
		IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.ApprovalAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := grantAuthority.VerifyApprovalSession(withoutChannel); err == nil || err.Error() != "approval_channel_required" {
		t.Fatalf("channel-less assertion accepted: %v", err)
	}
	signerAssertion, err := requestattestation.SignLocalAssertion(forgePrivate, requestattestation.LocalAssertionClaims{
		Version: requestattestation.LocalAssertionVersion, AgentID: "agent-a", SessionID: "signed-session", RuntimeID: "openclaw",
		IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.LocalAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := grantAuthority.VerifyApprovalSession(signerAssertion); err == nil {
		t.Fatal("signer-only assertion accepted as an authority approval proof")
	}
	standing := true
	input := domain.GrantRequestInput{Purpose: "Canary E2E", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeAgent, Standing: &standing}
	result, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}, domain.Channel{Adapter: "ikat", Target: "channel-1"}, input, "agent", nil)
	if err != nil {
		t.Fatal(err)
	}
	if result.State != "pending" || result.NotificationState != "failed" || adapter.publishCount != 1 {
		t.Fatalf("request result=%#v", result)
	}
	createdRequest, err := persistent.Request(t.Context(), result.RequestID)
	if err != nil || createdRequest.ExpiresAt == nil || createdRequest.ExpiresAt.Sub(now) != 24*time.Hour {
		t.Fatalf("request expiry=%s err=%v", createdRequest.ExpiresAt, err)
	}
	now = now.Add(29 * time.Second)
	grantAuthority.RunMaintenance(t.Context())
	if adapter.publishCount != 1 {
		t.Fatalf("notification retried before backoff elapsed: %d publishes", adapter.publishCount)
	}
	now = now.Add(2 * time.Second)
	grantAuthority.RunMaintenance(t.Context())
	if adapter.publishCount != 2 {
		t.Fatalf("notification was not retried after backoff: %d publishes", adapter.publishCount)
	}
	retried, err := persistent.Request(t.Context(), result.RequestID)
	if err != nil || retried.NotificationState != "delivered" || retried.MessageReference != "message-1" {
		t.Fatalf("retried request=%#v err=%v", retried, err)
	}
	adapter.interaction = channel.Interaction{RequestID: result.RequestID, Nonce: adapter.nonce, Approve: true, OptionIndex: 0, ActorID: "approver", ChannelTarget: "channel-1", MessageReference: "message-1"}
	if err := grantAuthority.HandleInteraction(t.Context(), "ikat", nil); err != nil {
		t.Fatal(err)
	}
	if adapter.settled != "approved" {
		t.Fatalf("settled=%q", adapter.settled)
	}
	service, err := persistent.AuthenticateService(t.Context(), serviceToken)
	if err != nil {
		t.Fatal(err)
	}
	decision, err := grantAuthority.Authorize(t.Context(), service, identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-b"}, AuthorizeInput{Scope: domain.ScopeAgent, Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`)})
	if err != nil || !decision.Allowed {
		t.Fatalf("second session decision=%#v err=%v", decision, err)
	}
	other, err := grantAuthority.Authorize(t.Context(), service, identity.Principal{AgentID: "agent-b", SessionFingerprint: "session-x"}, AuthorizeInput{Scope: domain.ScopeAgent, Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`)})
	if err != nil || other.Allowed {
		t.Fatalf("other agent decision=%#v err=%v", other, err)
	}
	releaseResult, err := grantAuthority.Release(t.Context(), decision.GrantID, identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"})
	if err != nil || !releaseResult.Pending || adapter.release.ID != "" {
		t.Fatalf("release result=%#v published=%#v err=%v", releaseResult, adapter.release, err)
	}
	grantAuthority.RunMaintenance(t.Context())
	if adapter.release.ID != "" {
		t.Fatal("maintenance published a release request")
	}
	snapshot, err := grantAuthority.OperatorSnapshot(t.Context())
	if err != nil || len(snapshot.PendingReleases) != 1 {
		t.Fatalf("pending releases=%#v err=%v", snapshot.PendingReleases, err)
	}
	nonce, _ := snapshot.PendingReleases[0]["decision_nonce"].(string)
	if err := grantAuthority.OperatorDecideRelease(t.Context(), releaseResult.RequestID, nonce, "operator", true); err != nil {
		t.Fatal(err)
	}
	if adapter.releaseSettled != 0 {
		t.Fatal("operator decision posted an unannounced release to Ikat")
	}
	denied, err := grantAuthority.Authorize(t.Context(), service, identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}, AuthorizeInput{Scope: domain.ScopeAgent, Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`)})
	if err != nil || denied.Allowed {
		t.Fatalf("revoked decision=%#v err=%v", denied, err)
	}
}
