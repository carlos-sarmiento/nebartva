package store

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

type grantFixture struct {
	t         *testing.T
	store     *Store
	principal identity.Principal
	seeded    int
}

func newGrantFixture(t *testing.T, now time.Time) *grantFixture {
	t.Helper()
	persistent, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{
			{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"canary-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "canary-callback"},
			{ID: "other", DisplayName: "Other", Enabled: true, ServiceTokens: []config.Secret{"other-token"}, CallbackOrigin: "https://other.test", ValidationCallbackToken: "other-callback"},
		},
	}
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	return &grantFixture{t: t, store: persistent, principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}}
}

// seed creates an approved grant for serviceID; ttl nil makes it standing.
func (f *grantFixture) seed(serviceID string, ttl *int64, now time.Time) domain.Grant {
	f.t.Helper()
	f.seeded++
	payload := json.RawMessage(fmt.Sprintf(`{"resource":"item-%d"}`, f.seeded))
	option := domain.Option{Scope: domain.ScopeAgent, Standing: ttl == nil, TTLSeconds: ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Resource", Summary: "Read"}}
	request, _, err := f.store.CreateRequest(f.t.Context(), CreateRequestParams{
		Principal: f.principal, Service: domain.Service{ID: serviceID}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "test", ServiceID: serviceID, Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: ttl, Standing: &option.Standing},
		RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: validation, DecisionNonce: "nonce", Now: now, LifetimeSeconds: 3600,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	_, grant, err := f.store.Decide(f.t.Context(), request.ID, "nonce", "approver", option, true, now)
	if err != nil || grant == nil {
		f.t.Fatalf("grant=%#v err=%v", grant, err)
	}
	return *grant
}

func (f *grantFixture) notificationCount() int {
	f.t.Helper()
	var count int
	if err := f.store.db.QueryRow(`SELECT COUNT(*) FROM grant_revocation_notifications`).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func TestServiceGrantStatusOwnershipAndLifecycle(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ttl := int64(300)
	finite := f.seed("canary", &ttl, now)
	standing := f.seed("canary", nil, now)
	revoked := f.seed("canary", nil, now)
	foreign := f.seed("other", nil, now)

	status, err := f.store.ServiceGrantStatus(t.Context(), finite.ID, "canary", now)
	if err != nil || !status.Active || status.ExpiresAt == nil || *status.ExpiresAt != now.Add(5*time.Minute).Unix() || status.RevokedAt != nil || status.GrantID != finite.ID {
		t.Fatalf("finite status=%#v err=%v", status, err)
	}
	status, err = f.store.ServiceGrantStatus(t.Context(), finite.ID, "canary", now.Add(5*time.Minute))
	if err != nil || status.Active || status.ExpiresAt == nil {
		t.Fatalf("expired status=%#v err=%v", status, err)
	}
	status, err = f.store.ServiceGrantStatus(t.Context(), standing.ID, "canary", now.AddDate(10, 0, 0))
	if err != nil || !status.Active || status.ExpiresAt != nil || status.RevokedAt != nil {
		t.Fatalf("standing status=%#v err=%v", status, err)
	}
	if err := f.store.RevokeGrant(t.Context(), revoked.ID, "human", "operator", "test", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	status, err = f.store.ServiceGrantStatus(t.Context(), revoked.ID, "canary", now.Add(2*time.Minute))
	if err != nil || status.Active || status.RevokedAt == nil || *status.RevokedAt != now.Add(time.Minute).Unix() {
		t.Fatalf("revoked status=%#v err=%v", status, err)
	}
	for _, test := range []struct{ grant, service string }{{foreign.ID, "canary"}, {finite.ID, "other"}, {"missing", "canary"}} {
		if _, err := f.store.ServiceGrantStatus(t.Context(), test.grant, test.service, now); !errors.Is(err, ErrNotFound) {
			t.Fatalf("grant %s via %s err=%v", test.grant, test.service, err)
		}
	}
}

func TestEveryRevocationPathEnqueuesExactlyOneNotification(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ttl := int64(300)
	expect := func(grantID, reason string, revokedAt time.Time, total int) {
		t.Helper()
		notification, err := f.store.RevocationNotificationByGrant(ctx, grantID)
		if err != nil || notification.State != "pending" || notification.Reason != reason || !notification.RevokedAt.Equal(revokedAt) || notification.ServiceID != "canary" || notification.Attempts != 0 {
			t.Fatalf("notification=%#v err=%v", notification, err)
		}
		if count := f.notificationCount(); count != total {
			t.Fatalf("notification count=%d want %d", count, total)
		}
	}

	// Operator revocation.
	operator := f.seed("canary", nil, now)
	if err := f.store.RevokeGrant(ctx, operator.ID, "human", "operator", "compromised", now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(operator.ID, "compromised", now.Add(time.Minute), 1)
	if err := f.store.RevokeGrant(ctx, operator.ID, "human", "operator", "again", now.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second revocation err=%v", err)
	}
	expect(operator.ID, "compromised", now.Add(time.Minute), 1)

	// Agent and service releases require approval before revocation.
	agentRelease := f.seed("canary", &ttl, now)
	released, releaseID, err := f.store.ReleaseGrant(ctx, agentRelease.ID, f.principal, now.Add(3*time.Minute))
	if err != nil || released || releaseID == "" {
		t.Fatalf("agent release=%v err=%v", released, err)
	}
	if err := f.store.IssueReleaseOperatorNonce(ctx, releaseID, "approve"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DecideGrantRelease(ctx, releaseID, "approve", "operator", true, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(agentRelease.ID, "release_approved", now.Add(3*time.Minute), 2)
	serviceRelease := f.seed("canary", &ttl, now)
	released, releaseID, err = f.store.ReleaseServiceGrant(ctx, serviceRelease.ID, "canary", f.principal, now.Add(4*time.Minute))
	if err != nil || released || releaseID == "" {
		t.Fatalf("service release=%v err=%v", released, err)
	}
	if err := f.store.IssueReleaseOperatorNonce(ctx, releaseID, "approve"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DecideGrantRelease(ctx, releaseID, "approve", "operator", true, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(serviceRelease.ID, "release_approved", now.Add(4*time.Minute), 3)
	// Idempotent service re-release of a revoked grant revokes nothing new.
	if released, _, err := f.store.ReleaseServiceGrant(ctx, serviceRelease.ID, "canary", f.principal, now.Add(5*time.Minute)); err != nil || !released {
		t.Fatalf("repeat service release=%v err=%v", released, err)
	}
	expect(serviceRelease.ID, "release_approved", now.Add(4*time.Minute), 3)

	// Standing release: denial enqueues nothing, approval enqueues one.
	standing := f.seed("canary", nil, now)
	_, requestID, err := f.store.ReleaseGrant(ctx, standing.ID, f.principal, now.Add(6*time.Minute))
	if err != nil || requestID == "" {
		t.Fatalf("release request=%q err=%v", requestID, err)
	}
	if err := f.store.IssueReleaseOperatorNonce(ctx, requestID, "deny-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DecideGrantRelease(ctx, requestID, "deny-nonce", "operator", false, now.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if count := f.notificationCount(); count != 3 {
		t.Fatalf("denied release enqueued a notification: %d", count)
	}
	_, requestID, err = f.store.ReleaseGrant(ctx, standing.ID, f.principal, now.Add(8*time.Minute))
	if err != nil || requestID == "" {
		t.Fatalf("second release request=%q err=%v", requestID, err)
	}
	if err := f.store.IssueReleaseDecisionNonce(ctx, requestID, "channel-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DecideGrantReleaseChannel(ctx, requestID, "channel-nonce", "approver", true, now.Add(9*time.Minute)); err != nil {
		t.Fatal(err)
	}
	expect(standing.ID, "standing_release_approved", now.Add(9*time.Minute), 4)

	// Every revoked grant has exactly one notification, and nothing else does.
	var mismatched int
	if err := f.store.db.QueryRow(`SELECT COUNT(*) FROM grants g LEFT JOIN grant_revocation_notifications n ON n.grant_id=g.id WHERE (g.revoked_at IS NULL) <> (n.id IS NULL)`).Scan(&mismatched); err != nil || mismatched != 0 {
		t.Fatalf("grants without matching notification=%d err=%v", mismatched, err)
	}
}

func TestRevocationDeliveryStateMachine(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	revoke := func() RevocationNotification {
		t.Helper()
		grant := f.seed("canary", nil, now)
		if err := f.store.RevokeGrant(ctx, grant.ID, "human", "operator", "test", now); err != nil {
			t.Fatal(err)
		}
		notification, err := f.store.RevocationNotificationByGrant(ctx, grant.ID)
		if err != nil {
			t.Fatal(err)
		}
		return notification
	}
	due := func(at time.Time) map[string]bool {
		t.Helper()
		rows, err := f.store.DueRevocationNotifications(ctx, at, 30*time.Second, 50, 50, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids := map[string]bool{}
		for _, row := range rows {
			ids[row.ID] = true
		}
		return ids
	}
	delivered, skipped, retried, abandoned := revoke(), revoke(), revoke(), revoke()
	if ids := due(now); len(ids) != 4 {
		t.Fatalf("new notifications are not immediately due: %v", ids)
	}
	if state, err := f.store.RecordRevocationDelivery(ctx, delivered.ID, "delivered", "", 3, now); err != nil || state != "delivered" {
		t.Fatalf("delivered state=%q err=%v", state, err)
	}
	// Every service is pushed since schema 11, so "skipped" is no longer an
	// outcome; only rows settled before then carry that state.
	if _, err := f.store.RecordRevocationDelivery(ctx, skipped.ID, "skipped", "", 3, now); err == nil {
		t.Fatal("skipped outcome accepted")
	}
	if state, err := f.store.RecordRevocationDelivery(ctx, skipped.ID, "delivered", "", 3, now); err != nil || state != "delivered" {
		t.Fatalf("formerly skipped state=%q err=%v", state, err)
	}
	if _, err := f.store.RecordRevocationDelivery(ctx, delivered.ID, "failed", "late", 3, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("settled notification accepted another attempt: %v", err)
	}
	if _, err := f.store.RecordRevocationDelivery(ctx, retried.ID, "bogus", "", 3, now); err == nil {
		t.Fatal("unknown outcome accepted")
	}
	for _, id := range []string{retried.ID, abandoned.ID} {
		if state, err := f.store.RecordRevocationDelivery(ctx, id, "failed", "revocation_undelivered: http_status_500", 3, now); err != nil || state != "failed" {
			t.Fatalf("failed state=%q err=%v", state, err)
		}
	}
	if ids := due(now.Add(29 * time.Second)); len(ids) != 0 {
		t.Fatalf("failed notifications retried before backoff: %v", ids)
	}
	if ids := due(now.Add(30 * time.Second)); len(ids) != 2 || !ids[retried.ID] || !ids[abandoned.ID] {
		t.Fatalf("failed notifications not due after backoff: %v", ids)
	}
	if state, err := f.store.RecordRevocationDelivery(ctx, retried.ID, "delivered", "", 3, now.Add(30*time.Second)); err != nil || state != "delivered" {
		t.Fatalf("retry state=%q err=%v", state, err)
	}
	for attempt, want := range []string{"failed", "abandoned"} {
		at := now.Add(time.Duration(attempt+1) * 30 * time.Second)
		if state, err := f.store.RecordRevocationDelivery(ctx, abandoned.ID, "failed", "revocation_undelivered: transport_failed", 3, at); err != nil || state != want {
			t.Fatalf("attempt %d state=%q err=%v", attempt+2, state, err)
		}
	}
	if ids := due(now.Add(time.Hour)); len(ids) != 0 {
		t.Fatalf("settled notifications still due: %v", ids)
	}
	final := map[string]struct {
		state    string
		attempts int
	}{delivered.ID: {"delivered", 1}, skipped.ID: {"delivered", 1}, retried.ID: {"delivered", 2}, abandoned.ID: {"abandoned", 3}}
	for id, want := range final {
		var state string
		var attempts int
		var settledAt sql.NullInt64
		if err := f.store.db.QueryRow(`SELECT state,attempts,settled_at FROM grant_revocation_notifications WHERE id=?`, id).Scan(&state, &attempts, &settledAt); err != nil || state != want.state || attempts != want.attempts || !settledAt.Valid {
			t.Fatalf("notification %s state=%q attempts=%d settled=%v err=%v", id, state, attempts, settledAt, err)
		}
	}
	var audits int
	if err := f.store.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='grant.revocation_notification_abandoned' AND object_id=?`, abandoned.GrantID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("abandonment audit count=%d err=%v", audits, err)
	}
}

func TestMigratesVersionFourServicesTable(t *testing.T) {
	directory := t.TempDir()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	// The version 4 services table, before revocation_url existed.
	if _, err := db.Exec(`CREATE TABLE services (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  validation_url TEXT NOT NULL,
  callback_token_hash TEXT NOT NULL,
  callback_last_checked_at INTEGER,
  callback_last_success_at INTEGER,
  callback_last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
INSERT INTO services(id,display_name,enabled,validation_url,callback_token_hash,created_at,updated_at) VALUES('legacy','Legacy',1,'https://legacy.test/validate','hash',1,1);
PRAGMA user_version=4;`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		persistent, err := Open(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		var version int
		var origin string
		if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		if err := persistent.db.QueryRow(`SELECT callback_origin FROM services WHERE id='legacy'`).Scan(&origin); err != nil || origin != "https://legacy.test" {
			t.Fatalf("legacy callback_origin=%q err=%v", origin, err)
		}
		var legacyColumns int
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name IN ('validation_url','revocation_url')`).Scan(&legacyColumns); err != nil || legacyColumns != 0 {
			t.Fatalf("legacy columns=%d err=%v", legacyColumns, err)
		}
		if _, err := persistent.db.Exec(`SELECT id,state FROM grant_revocation_notifications`); err != nil {
			t.Fatal(err)
		}
		persistent.Close()
	}
}

// One service's backlog cannot crowd another service out of a batch, and
// services already being pushed are excluded.
func TestDueRevocationNotificationsBalancesServices(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ctx := t.Context()
	for range 60 {
		grant := f.seed("canary", nil, now)
		if err := f.store.RevokeGrant(ctx, grant.ID, "human", "operator", "backlog", now); err != nil {
			t.Fatal(err)
		}
	}
	late := f.seed("other", nil, now)
	if err := f.store.RevokeGrant(ctx, late.ID, "human", "operator", "late", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	count := func(exclude []string) map[string]int {
		t.Helper()
		rows, err := f.store.DueRevocationNotifications(ctx, now.Add(time.Minute), 30*time.Second, 50, 10, exclude)
		if err != nil {
			t.Fatal(err)
		}
		services := map[string]int{}
		for _, row := range rows {
			services[row.ServiceID]++
		}
		return services
	}
	if got := count(nil); got["canary"] != 10 || got["other"] != 1 {
		t.Fatalf("batch not balanced across services: %v", got)
	}
	if got := count([]string{"canary"}); got["canary"] != 0 || got["other"] != 1 {
		t.Fatalf("busy service not excluded: %v", got)
	}
}
