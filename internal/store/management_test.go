package store

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestManagementServiceBootstrapIsDurableAndCredentialsAreSeparate(t *testing.T) {
	now := time.Now().UTC()
	f := newGrantFixture(t, now)
	s := f.store
	if err := s.EnsureManagementService(t.Context(), "https://nebartva.example", now); err != nil {
		t.Fatal(err)
	}
	material, err := s.ServiceMaterial(t.Context(), domain.ManagementServiceID)
	if err != nil {
		t.Fatal(err)
	}
	if material.CallbackOrigin != "https://nebartva.example" || len(material.ServiceTokens) != 1 || len(material.ServiceTokens[0].Value()) < 32 || material.ServiceTokens[0] == material.ValidationCallbackToken {
		t.Fatal("bad management registration")
	}
	if !s.ManagementCallbackCredential(t.Context(), material.ValidationCallbackToken.Value()) || s.ManagementCallbackCredential(t.Context(), material.ServiceTokens[0].Value()) || s.ManagementCallbackCredential(t.Context(), "") {
		t.Fatal("callback credential roles overlap")
	}
	if err := s.SetServiceEnabled(t.Context(), domain.ManagementServiceID, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureManagementService(t.Context(), "https://changed.example", now); err != nil {
		t.Fatal(err)
	}
	after, err := s.ServiceMaterial(t.Context(), domain.ManagementServiceID)
	if err != nil || after.ValidationCallbackToken != material.ValidationCallbackToken || len(after.ServiceTokens) != 1 || after.ServiceTokens[0] != material.ServiceTokens[0] {
		t.Fatal("startup rotated material")
	}
	// The management registration's origin is always derived from Nebartva's
	// own public origin, in both the material and the service row.
	registration, err := s.ServiceRegistration(t.Context(), domain.ManagementServiceID)
	if err != nil || after.CallbackOrigin != "https://changed.example" || registration.CallbackOrigin != "https://changed.example" || registration.ValidationURL != "https://changed.example/.well-known/nebartva/validate" || registration.RevocationURL != "https://changed.example/.well-known/nebartva/revocations" {
		t.Fatalf("management origin not derived: material=%q registration=%#v err=%v", after.CallbackOrigin, registration, err)
	}
	if _, err := s.Service(t.Context(), domain.ManagementServiceID); !errors.Is(err, ErrServiceDisabled) {
		t.Fatal("startup undid disable")
	}
	var derived int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.callback_origin_derived' AND object_id=?`, domain.ManagementServiceID).Scan(&derived); err != nil || derived != 1 {
		t.Fatalf("derived audit events=%d err=%v", derived, err)
	}
	// An unchanged origin is left alone.
	if err := s.EnsureManagementService(t.Context(), "https://changed.example/", now); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.callback_origin_derived' AND object_id=?`, domain.ManagementServiceID).Scan(&derived); err != nil || derived != 1 {
		t.Fatalf("unchanged origin rewritten: derived audit events=%d err=%v", derived, err)
	}
}

func TestManagedServiceArchiveAndDelete(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	f := newGrantFixture(t, now)
	s := f.store
	grant := f.seed("canary", nil, now)
	// A separate service's access must survive the archive.
	other := f.seed("other", nil, now)
	if _, _, err := s.ReleaseGrant(ctx, grant.ID, f.principal, now); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Request(ctx, other.RequestID)
	pending.ID = "" // reuse only its channel/identity details for a pending canary ask
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	request, _, err := s.CreateRequest(ctx, CreateRequestParams{Principal: f.principal, Service: domain.Service{ID: "canary"}, Origin: "agent", Channel: pending.Channel, Input: domain.GrantRequestInput{Purpose: "pending", ServiceID: "canary", Type: "pending.read"}, RawPayload: []byte(`{}`), Requested: option, CanonicalPayload: []byte(`{}`), Validation: domain.ValidationResponse{CanonicalType: "pending.read", CanonicalPayload: json.RawMessage(`{}`), RequestedOption: option}, DecisionNonce: "pending", Now: now, LifetimeSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	registration, err := s.ServiceRegistration(ctx, "canary")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteService(ctx, "canary", registration.Revision, "manager", now); !errors.Is(err, ErrServiceEnabled) {
		t.Fatalf("enabled delete: %v", err)
	}
	if err := s.SetServiceEnabledAs(ctx, "canary", false, "agent", "manager", registration.Revision, now); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteService(ctx, "canary", registration.Revision+1, "manager", now); !errors.Is(err, ErrServiceHasActiveGrants) {
		t.Fatalf("active delete: %v", err)
	}
	denied, n, err := s.ArchiveService(ctx, "canary", registration.Revision+1, "manager", now)
	if err != nil || n != 1 || len(denied.Requests) != 1 || len(denied.Releases) != 1 {
		t.Fatalf("archive: %+v %d %v", denied, n, err)
	}
	if status, err := s.ServiceGrantStatus(ctx, grant.ID, "canary", now); err != nil || status.Active {
		t.Fatal("archive retained grant")
	}
	if status, err := s.ServiceGrantStatus(ctx, other.ID, "other", now); err != nil || !status.Active {
		t.Fatal("archive affected other service")
	}
	if _, err := s.Request(ctx, request.ID); err != nil {
		t.Fatal("archive deleted history")
	}
	if err := s.SetServiceEnabledAs(ctx, "canary", true, "agent", "manager", 0, now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("archived service enabled")
	}
	// Legacy YAML and saved material must not resurrect tokens on startup.
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	registration, err = s.ServiceRegistration(ctx, "canary")
	if err != nil || registration.ArchivedAt == nil || registration.ActiveTokenCount != 0 {
		t.Fatalf("archive lost: %+v %v", registration, err)
	}
	if err := s.DeleteService(ctx, "canary", registration.Revision, "manager", now); err != nil {
		t.Fatal(err)
	}
	material := config.ServiceConfig{ID: "canary", Enabled: true, DisplayName: "Stale", ServiceTokens: []config.Secret{"stale"}, ValidationCallbackToken: "stale", CallbackOrigin: "https://canary.test"}
	cfg.Services = []config.ServiceConfig{material}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ServiceRegistration(ctx, "canary"); !errors.Is(err, ErrNotFound) {
		t.Fatal("deleted service imported again")
	}
	page, err := s.AuditHistory(ctx, HistoryQuery{Limit: 100, Clauses: []HistoryClause{{Field: "actor", Values: []string{"manager"}}}})
	if err != nil {
		t.Fatal(err)
	}
	var deleted, archived bool
	for _, item := range page.Items {
		if item["actor_type"] != "agent" {
			t.Fatal("management audit forged human")
		}
		deleted = deleted || item["event_type"] == "service.deleted"
		archived = archived || item["event_type"] == "service.archived"
	}
	if !deleted || !archived {
		t.Fatal("missing lifecycle audit")
	}
	if s.notificationCountForTest(t, other.ID) != 0 {
		t.Fatal("unrelated revocation notification")
	}
}
func (s *Store) notificationCountForTest(t *testing.T, id string) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM grant_revocation_notifications WHERE grant_id=?`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestManagementSelectorsAndCredentialFreeRead(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	f := newGrantFixture(t, now)
	s := f.store
	first := f.seed("canary", nil, now)
	second := f.seed("other", nil, now)
	if _, err := s.RevokeGrants(ctx, ManagementSelector{}, "manager", "test", now); err == nil {
		t.Fatal("empty selector revoked everything")
	}
	if _, err := s.RevokeGrants(ctx, ManagementSelector{All: true, ServiceID: "canary"}, "manager", "test", now); err == nil {
		t.Fatal("ambiguous selector accepted")
	}
	n, err := s.RevokeGrants(ctx, ManagementSelector{ServiceID: "canary"}, "manager", "compromised", now)
	if err != nil || n != 1 {
		t.Fatalf("scoped revoke: %d %v", n, err)
	}
	if s.notificationCountForTest(t, first.ID) != 1 || s.notificationCountForTest(t, second.ID) != 0 {
		t.Fatal("revocation outbox mismatch")
	}
	n, err = s.RevokeGrants(ctx, ManagementSelector{All: true}, "manager", "all", now)
	if err != nil || n != 1 {
		t.Fatalf("revoke all: %d %v", n, err)
	}
	page, err := s.ServiceRegistrations(ctx, HistoryQuery{Limit: 1})
	if err != nil || len(page.Items) != 1 || page.NextCursor == "" {
		t.Fatalf("page: %+v %v", page, err)
	}
	page2, err := s.ServiceRegistrations(ctx, HistoryQuery{Limit: 1, Cursor: page.NextCursor})
	if err != nil || len(page2.Items) != 1 || page.Items[0]["id"] == page2.Items[0]["id"] {
		t.Fatal("service cursor repeats row")
	}
	raw, _ := json.Marshal(page)
	for _, secret := range []string{"canary-token", "canary-callback", "other-token", "other-callback"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("service read leaked credentials")
		}
	}
	reg, err := s.ServiceRegistration(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	material, err := s.ServiceMaterial(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	material.DisplayName = "Changed"
	if err := s.SaveServiceAs(ctx, material, false, "agent", "manager", reg.Revision, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveServiceAs(ctx, material, false, "agent", "manager", reg.Revision, now); !errors.Is(err, ErrServiceConflict) {
		t.Fatal("stale edit overwrote newer state")
	}
}

func TestManagementCanDenyAndRevokeAnotherPrincipal(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC()
	f := newGrantFixture(t, now)
	own := f.seed("canary", nil, now)
	// Fixture for an existing keyless issuer principal, distinct from the manager.
	if _, err := f.store.db.Exec(`INSERT INTO agents(id,enabled,created_at,updated_at) VALUES('ilekun.fixture',1,?,?)`, now.Unix(), now.Unix()); err != nil {
		t.Fatal(err)
	}
	f.principal.AgentID = "ilekun.fixture"
	f.principal.SessionFingerprint = "another-session"
	other := f.seed("canary", nil, now)
	if _, _, err := f.store.ReleaseGrant(ctx, other.ID, f.principal, now); err != nil {
		t.Fatal(err)
	}
	denied, err := f.store.DenyRequests(ctx, ManagementSelector{AgentID: "ilekun.fixture"}, "release", "manager", "keep access", now)
	if err != nil || len(denied.Releases) != 1 {
		t.Fatalf("deny other release: %+v %v", denied, err)
	}
	if status, err := f.store.ServiceGrantStatus(ctx, other.ID, "canary", now); err != nil || !status.Active {
		t.Fatal("release denial revoked grant")
	}
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	pending, _, err := f.store.CreateRequest(ctx, CreateRequestParams{Principal: f.principal, Service: domain.Service{ID: "canary"}, Origin: "agent", Channel: domain.Channel{Adapter: "operator", Target: "ui"}, Input: domain.GrantRequestInput{Purpose: "pending", Type: "pending.read"}, RawPayload: []byte(`{}`), Requested: option, CanonicalPayload: []byte(`{}`), Validation: domain.ValidationResponse{CanonicalType: "pending.read", CanonicalPayload: json.RawMessage(`{}`), RequestedOption: option}, DecisionNonce: "pending", Now: now, LifetimeSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	denied, err = f.store.DenyRequests(ctx, ManagementSelector{AgentID: "ilekun.fixture"}, "access", "manager", "deny other owner", now)
	if err != nil || len(denied.Requests) != 1 || denied.Requests[0].ID != pending.ID {
		t.Fatalf("deny other access: %+v %v", denied, err)
	}
	n, err := f.store.RevokeGrants(ctx, ManagementSelector{AgentID: "ilekun.fixture"}, "manager", "revoke other owner", now)
	if err != nil || n != 1 {
		t.Fatalf("revoke other: %d %v", n, err)
	}
	if status, err := f.store.ServiceGrantStatus(ctx, own.ID, "canary", now); err != nil || !status.Active {
		t.Fatal("owner selector affected unrelated grant")
	}
	if status, err := f.store.ServiceGrantStatus(ctx, other.ID, "canary", now); err != nil || status.Active {
		t.Fatal("other owner's grant remains active")
	}
	if err := f.store.SetServiceEnabled(ctx, "canary", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.store.CreateRequest(ctx, CreateRequestParams{Service: domain.Service{ID: "canary"}, Now: now}); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("disabled service accepted stale request: %v", err)
	}
}
