package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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

type revocationReceiver struct {
	mu     sync.Mutex
	status int
	pushes []domain.GrantRevocationNotification
}

func (r *revocationReceiver) setStatus(status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status = status
}

func (r *revocationReceiver) received() []domain.GrantRevocationNotification {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]domain.GrantRevocationNotification(nil), r.pushes...)
}

func TestRevocationPushDeliveryRetryAndAbandonment(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	receiver := &revocationReceiver{status: http.StatusNoContent}
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/.well-known/nebartva/revocations" || request.Header.Get("Authorization") != "Bearer "+callbackToken || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected push %s %s", request.Method, request.URL.Path)
		}
		body, _ := io.ReadAll(request.Body)
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		var notification domain.GrantRevocationNotification
		if err := decoder.Decode(&notification); err != nil {
			t.Errorf("push body=%s err=%v", body, err)
		}
		receiver.mu.Lock()
		receiver.pushes = append(receiver.pushes, notification)
		status := receiver.status
		receiver.mu.Unlock()
		response.WriteHeader(status)
	}))
	defer server.Close()
	previousTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previousTransport }()

	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(3600 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{
			{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"canary-service-token-with-at-least-32-bytes"}, CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)},
			{ID: "quiet", DisplayName: "Quiet", Enabled: true, ServiceTokens: []config.Secret{"quiet-service-token-with-at-least-32-bytes"}, CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)},
		},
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
	adapter := &fakeAdapter{}
	grantAuthority := New(cfg, persistent, adapter)
	grantAuthority.now = func() time.Time { return now }
	// Every revoking call returns before its push; wait so assertions and clock
	// changes never race the background worker.
	settle := func() { grantAuthority.revocationWorkers.Wait() }
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}
	seeded := 0
	seed := func(serviceID string, ttl *int64) string {
		t.Helper()
		seeded++
		payload := json.RawMessage(fmt.Sprintf(`{"resource":"item-%d"}`, seeded))
		option := domain.Option{Scope: domain.ScopeAgent, Standing: ttl == nil, TTLSeconds: ttl}
		request, _, err := persistent.CreateRequest(t.Context(), store.CreateRequestParams{
			Principal: principal, Service: domain.Service{ID: serviceID}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"},
			Input:      domain.GrantRequestInput{Purpose: "test", ServiceID: serviceID, Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: ttl, Standing: &option.Standing},
			RawPayload: payload, Requested: option, CanonicalPayload: payload, DecisionNonce: "nonce", Now: now, LifetimeSeconds: 3600,
			Validation: domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Resource", Summary: "Read"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, grant, err := persistent.Decide(t.Context(), request.ID, "nonce", "approver", option, true, now)
		if err != nil || grant == nil {
			t.Fatalf("grant=%#v err=%v", grant, err)
		}
		return grant.ID
	}
	state := func(grantID string) (string, int) {
		t.Helper()
		notification, err := persistent.RevocationNotificationByGrant(t.Context(), grantID)
		if err != nil {
			t.Fatal(err)
		}
		return notification.State, notification.Attempts
	}
	expectPush := func(index int, grantID, reason string) {
		t.Helper()
		pushes := receiver.received()
		if len(pushes) != index+1 {
			t.Fatalf("pushes=%d want %d: %#v", len(pushes), index+1, pushes)
		}
		if want := (domain.GrantRevocationNotification{GrantID: grantID, RevokedAt: now.Unix(), Reason: reason}); pushes[index] != want {
			t.Fatalf("push=%#v want %#v", pushes[index], want)
		}
		if got, _ := state(grantID); got != "delivered" {
			t.Fatalf("grant %s notification state=%q", grantID, got)
		}
	}
	service, err := persistent.Service(t.Context(), "canary")
	if err != nil {
		t.Fatal(err)
	}
	ttl := int64(300)

	// Each revocation path pushes promptly, without waiting for maintenance.
	operatorGrant := seed("canary", nil)
	if err := grantAuthority.Revoke(t.Context(), operatorGrant, "human", "operator", "compromised"); err != nil {
		t.Fatal(err)
	}
	settle()
	expectPush(0, operatorGrant, "compromised")
	agentGrant := seed("canary", &ttl)
	result, releaseErr := grantAuthority.Release(t.Context(), agentGrant, principal)
	if releaseErr != nil || result.Released || !result.Pending {
		t.Fatalf("agent release=%#v err=%v", result, releaseErr)
	}
	snapshot, snapshotErr := grantAuthority.OperatorSnapshot(t.Context())
	if snapshotErr != nil || len(snapshot.PendingReleases) != 1 {
		t.Fatalf("pending releases=%#v err=%v", snapshot.PendingReleases, snapshotErr)
	}
	approvalNonce, _ := snapshot.PendingReleases[0]["decision_nonce"].(string)
	if err := grantAuthority.OperatorDecideRelease(t.Context(), result.RequestID, approvalNonce, "operator", true); err != nil {
		t.Fatal(err)
	}
	settle()
	expectPush(1, agentGrant, "release_approved")
	serviceGrant := seed("canary", &ttl)
	result, releaseErr = grantAuthority.ReleaseForService(t.Context(), serviceGrant, service, principal)
	if releaseErr != nil || result.Released || !result.Pending {
		t.Fatalf("service release=%#v err=%v", result, releaseErr)
	}
	snapshot, snapshotErr = grantAuthority.OperatorSnapshot(t.Context())
	if snapshotErr != nil || len(snapshot.PendingReleases) != 1 {
		t.Fatalf("pending releases=%#v err=%v", snapshot.PendingReleases, snapshotErr)
	}
	approvalNonce, _ = snapshot.PendingReleases[0]["decision_nonce"].(string)
	if err := grantAuthority.OperatorDecideRelease(t.Context(), result.RequestID, approvalNonce, "operator", true); err != nil {
		t.Fatal(err)
	}
	settle()
	expectPush(2, serviceGrant, "release_approved")
	operatorStanding := seed("canary", nil)
	release, err := grantAuthority.Release(t.Context(), operatorStanding, principal)
	if err != nil || !release.Pending {
		t.Fatalf("standing release=%#v err=%v", release, err)
	}
	snapshot, err = grantAuthority.OperatorSnapshot(t.Context())
	if err != nil || len(snapshot.PendingReleases) != 1 {
		t.Fatalf("pending releases=%#v err=%v", snapshot.PendingReleases, err)
	}
	nonce, _ := snapshot.PendingReleases[0]["decision_nonce"].(string)
	if err := grantAuthority.OperatorDecideRelease(t.Context(), release.RequestID, nonce, "operator", true); err != nil {
		t.Fatal(err)
	}
	settle()
	expectPush(3, operatorStanding, "standing_release_approved")
	grantAuthority.RunMaintenance(t.Context())
	settle()
	if adapter.release.ID != "" || adapter.releaseSettled != 0 {
		t.Fatalf("release flow contacted Ikat: request=%#v settlements=%d", adapter.release, adapter.releaseSettled)
	}
	channelStanding := seed("canary", nil)
	release, err = grantAuthority.Release(t.Context(), channelStanding, principal)
	if err != nil || !release.Pending {
		t.Fatalf("standing release=%#v err=%v", release, err)
	}
	// Previously delivered cards remain actionable after the dashboard-only change.
	if err := persistent.IssueReleaseDecisionNonce(t.Context(), release.RequestID, "legacy-release-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := persistent.MarkReleaseNotification(t.Context(), release.RequestID, "delivered", "release-message-1", now); err != nil {
		t.Fatal(err)
	}
	adapter.interaction = channel.Interaction{RequestID: release.RequestID, Nonce: "legacy-release-nonce", Approve: true, ActorID: "approver", ChannelTarget: "channel-1", MessageReference: "release-message-1"}
	if err := grantAuthority.HandleInteraction(t.Context(), "ikat", nil); err != nil {
		t.Fatal(err)
	}
	settle()
	expectPush(4, channelStanding, "standing_release_approved")

	// Every service is pushed at its derived revocation callback; a service
	// that keeps no grant state simply acknowledges.
	quietGrant := seed("quiet", nil)
	if err := grantAuthority.Revoke(t.Context(), quietGrant, "human", "operator", "done"); err != nil {
		t.Fatal(err)
	}
	settle()
	if got, attempts := state(quietGrant); got != "delivered" || attempts != 1 || len(receiver.received()) != 6 {
		t.Fatalf("quiet state=%q attempts=%d pushes=%d", got, attempts, len(receiver.received()))
	}

	// A 500 is retried by maintenance after the backoff and then delivered.
	receiver.setStatus(http.StatusInternalServerError)
	retried := seed("canary", nil)
	if err := grantAuthority.Revoke(t.Context(), retried, "human", "operator", "retry"); err != nil {
		t.Fatal(err)
	}
	settle()
	if got, attempts := state(retried); got != "failed" || attempts != 1 || len(receiver.received()) != 7 {
		t.Fatalf("failed state=%q attempts=%d pushes=%d", got, attempts, len(receiver.received()))
	}
	now = now.Add(29 * time.Second)
	grantAuthority.RunMaintenance(t.Context())
	settle()
	if len(receiver.received()) != 7 {
		t.Fatal("push retried before backoff elapsed")
	}
	receiver.setStatus(http.StatusOK)
	now = now.Add(2 * time.Second)
	grantAuthority.RunMaintenance(t.Context())
	settle()
	if got, attempts := state(retried); got != "delivered" || attempts != 2 || len(receiver.received()) != 8 {
		t.Fatalf("retried state=%q attempts=%d pushes=%d", got, attempts, len(receiver.received()))
	}

	// A persistently failing service is abandoned after the attempt budget.
	receiver.setStatus(http.StatusServiceUnavailable)
	abandoned := seed("canary", nil)
	if err := grantAuthority.Revoke(t.Context(), abandoned, "human", "operator", "abandon"); err != nil {
		t.Fatal(err)
	}
	settle()
	for range revocationMaxAttempts + 3 {
		now = now.Add(revocationRetryAfter)
		grantAuthority.RunMaintenance(t.Context())
		settle()
	}
	if got, attempts := state(abandoned); got != "abandoned" || attempts != revocationMaxAttempts || len(receiver.received()) != 8+revocationMaxAttempts {
		t.Fatalf("abandoned state=%q attempts=%d pushes=%d", got, attempts, len(receiver.received()))
	}
}

// A slow callback delays only its own service: another service's revocation
// is pushed while it hangs, rows skipped meanwhile follow as soon as its worker
// finishes, and a failing service's pass stops at its first failure.
func TestRevocationPushIsolatesSlowServices(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	release := make(chan struct{})
	entered := make(chan struct{}, 128)
	var mu sync.Mutex
	slowStatuses := []int{http.StatusInternalServerError}
	slowDefault := http.StatusNoContent
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		// Both services share one origin, as two registrations may; the
		// callback credential tells them apart.
		if request.URL.Path != "/.well-known/nebartva/revocations" {
			t.Errorf("unexpected push path %s", request.URL.Path)
		}
		if request.Header.Get("Authorization") == "Bearer fast-"+callbackToken {
			response.WriteHeader(http.StatusNoContent)
			return
		}
		entered <- struct{}{}
		select {
		case <-release:
		case <-request.Context().Done():
			return
		}
		mu.Lock()
		status := slowDefault
		if len(slowStatuses) > 0 {
			status, slowStatuses = slowStatuses[0], slowStatuses[1:]
		}
		mu.Unlock()
		response.WriteHeader(status)
	}))
	defer server.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	previousTransport := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = previousTransport }()

	public, _, _ := ed25519.GenerateKey(nil)
	service := func(id string) config.ServiceConfig {
		return config.ServiceConfig{ID: id, DisplayName: id, Enabled: true, ServiceTokens: []config.Secret{config.Secret(id + "-service-token-with-at-least-32-bytes")}, CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(id + "-" + callbackToken)}
	}
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(3600 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{service("slow"), service("fast")},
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
	grantAuthority := New(cfg, persistent, &fakeAdapter{})
	var clock sync.Mutex
	grantAuthority.now = func() time.Time { clock.Lock(); defer clock.Unlock(); return now }
	advance := func(d time.Duration) { clock.Lock(); now = now.Add(d); clock.Unlock() }
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}
	seeded := 0
	revoke := func(serviceID string) string {
		t.Helper()
		seeded++
		payload := json.RawMessage(fmt.Sprintf(`{"resource":"item-%d"}`, seeded))
		option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
		request, _, err := persistent.CreateRequest(t.Context(), store.CreateRequestParams{
			Principal: principal, Service: domain.Service{ID: serviceID}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"},
			Input:      domain.GrantRequestInput{Purpose: "test", ServiceID: serviceID, Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &option.Standing},
			RawPayload: payload, Requested: option, CanonicalPayload: payload, DecisionNonce: "nonce", Now: grantAuthority.now(), LifetimeSeconds: 3600,
			Validation: domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Resource", Summary: "Read"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, grant, err := persistent.Decide(t.Context(), request.ID, "nonce", "approver", option, true, grantAuthority.now())
		if err != nil || grant == nil {
			t.Fatalf("grant=%#v err=%v", grant, err)
		}
		if err := grantAuthority.Revoke(t.Context(), grant.ID, "human", "operator", "test"); err != nil {
			t.Fatal(err)
		}
		return grant.ID
	}
	state := func(grantID string) (string, int) {
		t.Helper()
		notification, err := persistent.RevocationNotificationByGrant(t.Context(), grantID)
		if err != nil {
			t.Fatal(err)
		}
		return notification.State, notification.Attempts
	}
	waitFor := func(what string, done func() bool) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); !done(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}

	slowFirst := revoke("slow")
	<-entered // the slow callback now hangs
	// A backlog larger than a whole batch queues behind the hanging service.
	var backlog []string
	for range revocationBatchSize + 5 {
		backlog = append(backlog, revoke("slow"))
	}
	fast := revoke("fast")
	waitFor("fast delivery while slow hangs behind a full batch", func() bool { got, _ := state(fast); return got == "delivered" })
	if got, attempts := state(slowFirst); got != "pending" || attempts != 0 {
		t.Fatalf("slow push finished early: %q %d", got, attempts)
	}
	if got, attempts := state(backlog[0]); got != "pending" || attempts != 0 {
		t.Fatalf("backlog row pushed concurrently: %q %d", got, attempts)
	}

	close(release) // first slow push fails; the deferred backlog drains in batches
	waitFor("deferred slow backlog", func() bool {
		for _, grantID := range backlog {
			if got, _ := state(grantID); got != "delivered" {
				return false
			}
		}
		return true
	})
	grantAuthority.revocationWorkers.Wait()
	if got, attempts := state(slowFirst); got != "failed" || attempts != 1 {
		t.Fatalf("first slow row: %q %d", got, attempts)
	}

	// With both rows due in one pass, a failing service stops at its first
	// failure instead of spending a timeout on every row.
	mu.Lock()
	slowDefault = http.StatusServiceUnavailable // every slow push now fails
	mu.Unlock()
	third := revoke("slow")
	grantAuthority.revocationWorkers.Wait()
	advance(revocationRetryAfter)
	grantAuthority.RunMaintenance(t.Context())
	grantAuthority.revocationWorkers.Wait()
	_, firstAttempts := state(slowFirst)
	_, thirdAttempts := state(third)
	if firstAttempts+thirdAttempts != 3 {
		t.Fatalf("expected exactly one retry in the pass, attempts first=%d third=%d", firstAttempts, thirdAttempts)
	}
}
