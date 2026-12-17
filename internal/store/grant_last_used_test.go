package store

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

func grantLastUsed(t *testing.T, s *Store, grantID string) sql.NullInt64 {
	t.Helper()
	var value sql.NullInt64
	if err := s.db.QueryRow(`SELECT last_used_at FROM grants WHERE id=?`, grantID).Scan(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func snapshotLastUsed(t *testing.T, s *Store, grantID string, now time.Time) (any, bool) {
	t.Helper()
	snapshot, err := s.OperatorSnapshot(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range snapshot.ActiveGrants {
		if row["id"] == grantID {
			value, found := row["last_used_at"]
			return value, found
		}
	}
	t.Fatalf("grant %s missing from snapshot", grantID)
	return nil, false
}

func TestAuthorizationRecordsGrantLastUsed(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ctx := t.Context()
	grant := f.seed("canary", nil, now)
	payload := []byte(`{"resource":"item-1"}`)
	service, err := f.store.Service(ctx, "canary")
	if err != nil {
		t.Fatal(err)
	}

	if value := grantLastUsed(t, f.store, grant.ID); value.Valid {
		t.Fatalf("new grant already used at %d", value.Int64)
	}
	if _, found := snapshotLastUsed(t, f.store, grant.ID, now); found {
		t.Fatal("unused grant reported last_used_at")
	}

	// A denied request for another capability does not touch the grant.
	if result, err := f.store.Authorize(ctx, service, f.principal, domain.ScopeAgent, "resource.read", []byte(`{"resource":"other"}`), "", now); err != nil || result.Allowed {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if grantLastUsed(t, f.store, grant.ID).Valid {
		t.Fatal("denied authorization stamped the grant")
	}

	used := now.Add(time.Hour)
	if result, err := f.store.Authorize(ctx, service, f.principal, domain.ScopeAgent, "resource.read", payload, "", used); err != nil || !result.Allowed {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	if value := grantLastUsed(t, f.store, grant.ID); value.Int64 != used.Unix() {
		t.Fatalf("last_used_at=%v want %d", value, used.Unix())
	}
	if value, found := snapshotLastUsed(t, f.store, grant.ID, used); !found || !value.(time.Time).Equal(used) {
		t.Fatalf("snapshot last_used_at=%v found=%v", value, found)
	}

	// Uses within the resolution window do not rewrite the stamp.
	if _, err := f.store.Authorize(ctx, service, f.principal, domain.ScopeAgent, "resource.read", payload, "", used.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
	if value := grantLastUsed(t, f.store, grant.ID); value.Int64 != used.Unix() {
		t.Fatalf("throttled use rewrote last_used_at=%d", value.Int64)
	}

	// The attested path records use as well.
	later := used.Add(48 * time.Hour)
	attested, err := f.store.AuthorizeAttested(ctx, service, f.principal, "local", "jti-last-used", "fingerprint-last-used", domain.ScopeAgent, MatchOptions{}, "resource.read", payload, "", later.Add(time.Minute), later)
	if err != nil || !attested.Authorization.Allowed {
		t.Fatalf("result=%#v err=%v", attested, err)
	}
	if value := grantLastUsed(t, f.store, grant.ID); value.Int64 != later.Unix() {
		t.Fatalf("attested last_used_at=%d want %d", value.Int64, later.Unix())
	}
}

func TestEventExcludedServiceStillRecordsGrantLastUsed(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_787_880_000, 0).UTC()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"canary-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "canary-callback"}},
		Audit:    config.AuditConfig{ExcludedEventServices: []string{"canary"}},
	}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	f := &grantFixture{t: t, store: persistent, principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}}
	grant := f.seed("canary", nil, now)
	service, err := persistent.Service(ctx, "canary")
	if err != nil {
		t.Fatal(err)
	}
	used := now.Add(time.Hour)
	if result, err := persistent.Authorize(ctx, service, f.principal, domain.ScopeAgent, "resource.read", []byte(`{"resource":"item-1"}`), "", used); err != nil || !result.Allowed {
		t.Fatalf("result=%#v err=%v", result, err)
	}
	var events int
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM authorization_events`).Scan(&events); err != nil || events != 0 {
		t.Fatalf("events=%d err=%v", events, err)
	}
	if value := grantLastUsed(t, persistent, grant.ID); value.Int64 != used.Unix() {
		t.Fatalf("last_used_at=%v want %d", value, used.Unix())
	}
}

func TestMigratesVersionFiveGrantsWithLastUsedBackfill(t *testing.T) {
	directory := t.TempDir()
	persistent, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_787_880_000, 0).UTC()
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"canary-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "canary-callback"}},
	}
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	f := &grantFixture{t: t, store: persistent, principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}}
	used := f.seed("canary", nil, now)
	unused := f.seed("canary", nil, now)
	// Rebuild the version 5 grants table: same rows, no last_used_at.
	if _, err := persistent.db.Exec(`PRAGMA foreign_keys=OFF;
ALTER TABLE grants DROP COLUMN last_used_at;
PRAGMA user_version=5;`); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{now.Unix() + 10, now.Unix() + 500} {
		if _, err := persistent.db.Exec(`INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,grant_id,decision,reason) VALUES(?,?,'canary','agent-a','agent',?,'allow','')`, newID(), at, used.ID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := persistent.db.Exec(`INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,grant_id,decision,reason) VALUES(?,?,'canary','agent-a','agent',?,'deny','no_matching_grant')`, newID(), now.Unix()+900, unused.ID); err != nil {
		t.Fatal(err)
	}
	persistent.Close()

	for range 2 {
		reopened, err := Open(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		var version int
		if err := reopened.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		if value := grantLastUsed(t, reopened, used.ID); value.Int64 != now.Unix()+500 {
			t.Fatalf("backfilled last_used_at=%v", value)
		}
		if value := grantLastUsed(t, reopened, unused.ID); value.Valid {
			t.Fatalf("deny event backfilled last_used_at=%v", value)
		}
		reopened.Close()
	}
}
