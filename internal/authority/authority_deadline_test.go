package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// configLifetime converts a lifetime in seconds to a configuration duration,
// saturating at the largest whole-second duration a configuration can
// express, so the overflow tests keep exercising the largest configurable
// window.
func configLifetime(seconds int64) duration.Duration {
	const maximum = int64(math.MaxInt64 / int64(time.Second))
	if seconds > maximum {
		seconds = maximum
	}
	return duration.Duration(time.Duration(seconds) * time.Second)
}

func newDeadlineAuthority(t *testing.T, lifetime int64, base time.Time, advanceOnValidate func()) (*Authority, *store.Store) {
	t.Helper()
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	validationServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+callbackToken {
			t.Error("callback not authenticated")
		}
		var input domain.ValidationRequest
		if json.NewDecoder(request.Body).Decode(&input) != nil {
			t.Error("invalid validation request")
		}
		if advanceOnValidate != nil {
			advanceOnValidate()
		}
		response.Header().Set("Content-Type", "application/json")
		payload := []byte(`{"resource":"status"}`)
		_ = json.NewEncoder(response).Encode(domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: payload, RequestedOption: input.Requested, Display: domain.Display{Title: "Canary read", Summary: "Read fixed status"}})
	}))
	// t.Cleanup runs LIFO at test end (the helper returns before RequestGrant
	// runs, so a plain defer would close the server and restore the transport
	// too early). Close the server last, restore the transport first.
	t.Cleanup(validationServer.Close)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = validationServer.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })
	forgePublic, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: configLifetime(lifetime), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(forgePublic)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{config.Secret("service-token-with-at-least-thirty-two-bytes")}, CallbackOrigin: validationServer.URL, ValidationCallbackToken: config.Secret(callbackToken)}},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, base); err != nil {
		t.Fatal(err)
	}
	grantAuthority := New(cfg, persistent, &fakeAdapter{})
	grantAuthority.now = func() time.Time { return base }
	return grantAuthority, persistent
}

func deadlineInput(deadline string) domain.GrantRequestInput {
	ttl := int64(900)
	payload := []byte(`{"resource":"status"}`)
	return domain.GrantRequestInput{Purpose: "test", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(payload), Scope: domain.ScopeSession, TTLSeconds: &ttl, RequestExpiresAt: deadline}
}

func requestExpiresAt(t *testing.T, persistent *store.Store, result RequestResult) time.Time {
	t.Helper()
	request, err := persistent.Request(t.Context(), result.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if request.ExpiresAt == nil {
		t.Fatal("request has no deadline")
	}
	return *request.ExpiresAt
}

func TestRequestGrantOmittedDeadlineUsesConfiguredDefault(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, 24*3600, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "channel"}, deadlineInput(""), "agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("omitted deadline: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(24 * time.Hour)) {
		t.Fatalf("omitted default = %v, want %v", got, base.Add(24*time.Hour))
	}
}

func TestRequestGrantCallerDeadlineShortensWithinConfig(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, 24*3600, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "channel"}, deadlineInput(base.Add(10*time.Minute).UTC().Format(time.RFC3339)), "agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("short deadline: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(10 * time.Minute)) {
		t.Fatalf("short deadline persisted = %v, want %v", got, base.Add(10*time.Minute))
	}
}

func TestRequestGrantCallerDeadlineClampedToConfiguredLifetime(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, 20*60, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "channel"}, deadlineInput(base.Add(25*time.Minute).UTC().Format(time.RFC3339)), "agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("clamp: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(20 * time.Minute)) {
		t.Fatalf("clamped deadline = %v, want %v", got, base.Add(20*time.Minute))
	}
}

func TestRequestGrantBoundaryEqualityAccepted(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, 3600, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "channel"}, deadlineInput(base.Add(time.Hour).UTC().Format(time.RFC3339)), "agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("boundary equality rejected: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(time.Hour)) {
		t.Fatalf("boundary deadline = %v, want %v", got, base.Add(time.Hour))
	}
}

func TestRequestGrantRejectsMalformedAndElapsedDeadlines(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}
	channel := domain.Channel{Adapter: "ikat", Target: "channel"}

	grantAuthority, _ := newDeadlineAuthority(t, 24*3600, base, nil)
	if _, err := grantAuthority.RequestGrant(t.Context(), principal, channel, deadlineInput("not-a-timestamp"), "agent", nil); !errors.Is(err, ErrRequestDeadlineInvalid) {
		t.Fatalf("malformed deadline: err=%v", err)
	}

	if _, err := grantAuthority.RequestGrant(t.Context(), principal, channel, deadlineInput(base.Add(-time.Minute).UTC().Format(time.RFC3339)), "agent", nil); !errors.Is(err, ErrRequestDeadlineInvalid) {
		t.Fatalf("elapsed deadline: err=%v", err)
	}
}

func TestRequestGrantRejectsDeadlineElapsingDuringValidation(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	var advanced atomic.Bool
	grantAuthority, _ := newDeadlineAuthority(t, 24*3600, base, func() { advanced.Store(true) })
	grantAuthority.now = func() time.Time {
		if advanced.Load() {
			return base.Add(31 * time.Minute)
		}
		return base
	}
	_, err := grantAuthority.RequestGrant(t.Context(), identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"}, domain.Channel{Adapter: "ikat", Target: "channel"}, deadlineInput(base.Add(30*time.Minute).UTC().Format(time.RFC3339)), "agent", nil)
	if !errors.Is(err, ErrRequestDeadlineInvalid) {
		t.Fatalf("callback overrun not rejected: err=%v", err)
	}
}
