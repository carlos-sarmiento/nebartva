package store

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

const coverageType = "canary.read"

var coveragePayload = []byte(`{"resource":"status"}`)

type coverageFixture struct {
	t       *testing.T
	store   *Store
	service domain.Service
	session identity.Principal
	other   identity.Principal
	seeded  int
	checks  int
}

func newCoverageFixture(t *testing.T, directory string, now time.Time) *coverageFixture {
	t.Helper()
	persistent, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"coverage-service-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "coverage-callback"}},
	}
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.Service(t.Context(), "canary")
	if err != nil {
		t.Fatal(err)
	}
	return &coverageFixture{
		t: t, store: persistent, service: service,
		session: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"},
		other:   identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-b"},
	}
}

func ttlOption(scope domain.Scope, seconds int64) domain.Option {
	return domain.Option{Scope: scope, TTLSeconds: &seconds}
}

var standingOption = domain.Option{Scope: domain.ScopeAgent, Standing: true}

// grant approves one request for the fixture capability. requested is the
// option the request asked for; selected is the approved option. override
// approves through the operator standing override instead of the channel.
func (f *coverageFixture) grant(requested, selected domain.Option, override bool, now time.Time) domain.Grant {
	f.t.Helper()
	f.seeded++
	nonce := fmt.Sprintf("coverage-nonce-%d", f.seeded)
	validation := domain.ValidationResponse{Valid: true, CanonicalType: coverageType, CanonicalPayload: coveragePayload, RequestedOption: requested, Display: domain.Display{Title: "Canary", Summary: "Read"}}
	if !override && selected != requested {
		validation.ApprovalOptions = []domain.Option{selected}
	}
	standing := requested.Standing
	request, _, err := f.store.CreateRequest(f.t.Context(), CreateRequestParams{
		Principal: f.session, Service: f.service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: fmt.Sprintf("coverage %d", f.seeded), Type: coverageType, Payload: coveragePayload, Scope: requested.Scope, Standing: &standing, TTLSeconds: requested.TTLSeconds},
		RawPayload: coveragePayload, Requested: requested, CanonicalPayload: coveragePayload, Validation: validation, DecisionNonce: nonce, Now: now, LifetimeSeconds: 3600,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	var grant *domain.Grant
	if override {
		if err := f.store.IssueOperatorNonce(f.t.Context(), request.ID, nonce+"-operator"); err != nil {
			f.t.Fatal(err)
		}
		_, grant, err = f.store.DecideOperator(f.t.Context(), request.ID, nonce+"-operator", "operator", standingOption, true, true, now)
	} else {
		_, grant, err = f.store.Decide(f.t.Context(), request.ID, nonce, "approver", selected, true, now)
	}
	if err != nil || grant == nil {
		f.t.Fatalf("grant=%#v err=%v", grant, err)
	}
	return *grant
}

func (f *coverageFixture) attested(principal identity.Principal, scope domain.Scope, jti string, now time.Time) domain.AuthorizationResult {
	f.t.Helper()
	result, err := f.store.AuthorizeAttested(f.t.Context(), f.service, principal, "local", jti, "fingerprint-"+jti, scope, MatchOptions{}, coverageType, coveragePayload, "operation", now.Add(time.Minute), now)
	if err != nil || result.Retry || result.Conflict {
		f.t.Fatalf("result=%#v err=%v", result, err)
	}
	return result.Authorization
}

func (f *coverageFixture) legacy(principal identity.Principal, scope domain.Scope, now time.Time) domain.AuthorizationResult {
	f.t.Helper()
	result, err := f.store.Authorize(f.t.Context(), f.service, principal, scope, coverageType, coveragePayload, "operation", now)
	if err != nil {
		f.t.Fatal(err)
	}
	return result
}

type coverageWant struct {
	grantID    string
	scope      domain.Scope
	expiresAt  *time.Time
	coveredBy  domain.Scope
	standing   bool
	overridden bool
}

func assertCovered(t *testing.T, label string, got domain.AuthorizationResult, want coverageWant) {
	t.Helper()
	if !got.Allowed || got.GrantID != want.grantID || got.Scope != want.scope || got.Reason != "" {
		t.Fatalf("%s: result=%#v want=%#v", label, got, want)
	}
	if (got.ExpiresAt == nil) != (want.expiresAt == nil) || (got.ExpiresAt != nil && !got.ExpiresAt.Equal(*want.expiresAt)) {
		t.Fatalf("%s: expires_at=%v want=%v", label, got.ExpiresAt, want.expiresAt)
	}
	if got.CoveredBy == nil || *got.CoveredBy != want.coveredBy || got.Standing == nil || *got.Standing != want.standing || got.Overridden == nil || *got.Overridden != want.overridden {
		t.Fatalf("%s: coverage covered_by=%v standing=%v overridden=%v want=%#v", label, got.CoveredBy, got.Standing, got.Overridden, want)
	}
}

func at(value time.Time) *time.Time { return &value }

// Both authorization surfaces share one matching rule set; run every case
// through request-attested and legacy authorization.
func eachSurface(t *testing.T, f *coverageFixture, run func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult)) {
	t.Helper()
	run("attested", func(principal identity.Principal, scope domain.Scope, now time.Time) domain.AuthorizationResult {
		f.checks++
		return f.attested(principal, scope, fmt.Sprintf("%s-%d", t.Name(), f.checks), now)
	})
	run("legacy", func(principal identity.Principal, scope domain.Scope, now time.Time) domain.AuthorizationResult {
		return f.legacy(principal, scope, now)
	})
}

func TestSessionAskPrefersSessionGrantOverAgentGrant(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	agent := f.grant(standingOption, standingOption, false, now)
	session := f.grant(ttlOption(domain.ScopeSession, 600), ttlOption(domain.ScopeSession, 600), false, now)
	eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
		assertCovered(t, name+" session ask", check(f.session, domain.ScopeSession, now), coverageWant{grantID: session.ID, scope: domain.ScopeSession, expiresAt: at(now.Add(10 * time.Minute)), coveredBy: domain.ScopeSession})
		// Another session of the same agent has no session grant and falls back.
		assertCovered(t, name+" other session", check(f.other, domain.ScopeSession, now), coverageWant{grantID: agent.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true})
		// A deprecated agent ask never sees the session grant.
		assertCovered(t, name+" agent ask", check(f.session, domain.ScopeAgent, now), coverageWant{grantID: agent.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true})
	})
}

func TestAgentGrantsCoverSessionAsks(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	t.Run("standing", func(t *testing.T) {
		f := newCoverageFixture(t, t.TempDir(), now)
		agent := f.grant(standingOption, standingOption, false, now)
		eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
			assertCovered(t, name, check(f.other, domain.ScopeSession, now.Add(time.Hour)), coverageWant{grantID: agent.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true})
		})
	})
	t.Run("finite", func(t *testing.T) {
		f := newCoverageFixture(t, t.TempDir(), now)
		agent := f.grant(ttlOption(domain.ScopeAgent, 3600), ttlOption(domain.ScopeAgent, 3600), false, now)
		eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
			assertCovered(t, name, check(f.other, domain.ScopeSession, now.Add(time.Minute)), coverageWant{grantID: agent.ID, scope: domain.ScopeAgent, expiresAt: at(now.Add(time.Hour)), coveredBy: domain.ScopeAgent})
			if result := check(f.other, domain.ScopeSession, now.Add(time.Hour)); result.Allowed || result.Reason != "no_matching_grant" || result.Scope != domain.ScopeSession {
				t.Fatalf("%s expired agent grant: %#v", name, result)
			}
		})
	})
}

func TestAgentAskKeepsAgentOnlySemantics(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	f.grant(ttlOption(domain.ScopeSession, 600), ttlOption(domain.ScopeSession, 600), false, now)
	eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
		if result := check(f.session, domain.ScopeAgent, now); result.Allowed || result.Reason != "no_matching_grant" || result.Scope != domain.ScopeAgent {
			t.Fatalf("%s agent ask matched a session grant: %#v", name, result)
		}
	})
	// The override of a time-limited request is reported to agent asks
	// exactly as stored: agent scope, standing, no lease.
	override := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
		assertCovered(t, name, check(f.session, domain.ScopeAgent, now), coverageWant{grantID: override.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true, overridden: true})
	})
}

func TestOverrideOfFiniteRequestIsARollingSessionLease(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	override := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	if override.Scope != domain.ScopeAgent || override.ExpiresAt != nil {
		t.Fatalf("override still creates an agent-scoped standing grant: %#v", override)
	}
	var stored string
	if err := f.store.db.QueryRow(`SELECT override_of FROM grants WHERE id=?`, override.ID).Scan(&stored); err != nil || stored != "finite" {
		t.Fatalf("override_of=%q err=%v", stored, err)
	}
	eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
		for _, when := range []time.Time{now, now.Add(30 * time.Hour), now.Add(400 * 24 * time.Hour)} {
			for _, principal := range []identity.Principal{f.session, f.other} {
				assertCovered(t, name+" lease "+when.String(), check(principal, domain.ScopeSession, when), coverageWant{grantID: override.ID, scope: domain.ScopeSession, expiresAt: at(when.Add(24 * time.Hour)), coveredBy: domain.ScopeSession, overridden: true})
			}
		}
	})
	// Sub-second check times still report a whole-second expiry.
	fractional := now.Add(1500 * time.Millisecond)
	assertCovered(t, "fractional", f.legacy(f.session, domain.ScopeSession, fractional), coverageWant{grantID: override.ID, scope: domain.ScopeSession, expiresAt: at(now.Add(time.Second + 24*time.Hour)), coveredBy: domain.ScopeSession, overridden: true})
	if err := f.store.RevokeGrant(t.Context(), override.ID, "human", "operator", "test", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if result := f.legacy(f.session, domain.ScopeSession, now.Add(2*time.Hour)); result.Allowed {
		t.Fatalf("revoked override lease still allowed: %#v", result)
	}
}

func TestOverrideOfStandingRequestReportsStanding(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	override := f.grant(standingOption, standingOption, true, now)
	eachSurface(t, f, func(name string, check func(identity.Principal, domain.Scope, time.Time) domain.AuthorizationResult) {
		want := coverageWant{grantID: override.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true, overridden: true}
		assertCovered(t, name+" session ask", check(f.session, domain.ScopeSession, now.Add(48*time.Hour)), want)
		assertCovered(t, name+" agent ask", check(f.session, domain.ScopeAgent, now.Add(48*time.Hour)), want)
	})
	status, err := f.store.ServiceGrantStatus(t.Context(), override.ID, "canary", now.Add(48*time.Hour))
	if err != nil || !status.Active || status.ExpiresAt != nil {
		t.Fatalf("standing override status=%#v err=%v", status, err)
	}
}

func TestSessionAskPrefersGenuineStandingOverOverrideLease(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	genuine := f.grant(standingOption, standingOption, false, now.Add(time.Second))
	assertCovered(t, "genuine", f.legacy(f.other, domain.ScopeSession, now.Add(time.Minute)), coverageWant{grantID: genuine.ID, scope: domain.ScopeAgent, coveredBy: domain.ScopeAgent, standing: true})
}

func TestGrantStatusReportsOverrideLease(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	override := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	for _, when := range []time.Time{now, now.Add(72 * time.Hour)} {
		status, err := f.store.ServiceGrantStatus(t.Context(), override.ID, "canary", when)
		if err != nil || !status.Active || status.ExpiresAt == nil || *status.ExpiresAt != when.Add(24*time.Hour).Unix() || status.RevokedAt != nil {
			t.Fatalf("lease status at %s=%#v err=%v", when, status, err)
		}
	}
	encoded, _ := json.Marshal(domain.GrantStatus{GrantID: "g"})
	if string(encoded) != `{"grant_id":"g","active":false,"expires_at":null,"revoked_at":null}` {
		t.Fatalf("grant status field set changed: %s", encoded)
	}
	revokedAt := now.Add(time.Hour)
	if err := f.store.RevokeGrant(t.Context(), override.ID, "human", "operator", "test", revokedAt); err != nil {
		t.Fatal(err)
	}
	status, err := f.store.ServiceGrantStatus(t.Context(), override.ID, "canary", now.Add(5*time.Hour))
	if err != nil || status.Active || status.ExpiresAt == nil || *status.ExpiresAt != revokedAt.Unix() || status.RevokedAt == nil || *status.RevokedAt != revokedAt.Unix() {
		t.Fatalf("revoked lease status=%#v err=%v", status, err)
	}
}

func TestOperatorSnapshotMarksOverriddenGrants(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	override := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	plain := f.grant(standingOption, standingOption, false, now)
	snapshot, err := f.store.OperatorSnapshot(t.Context(), now)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, row := range snapshot.ActiveGrants {
		switch row["id"] {
		case override.ID:
			seen++
			if row["overridden"] != true || row["override_of"] != "finite" {
				t.Fatalf("override row=%#v", row)
			}
		case plain.ID:
			seen++
			if _, present := row["override_of"]; row["overridden"] != false || present {
				t.Fatalf("plain row=%#v", row)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("active grants=%#v", snapshot.ActiveGrants)
	}
}

func TestExactRetryReturnsRecordedLease(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	override := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
	first := f.attested(f.session, domain.ScopeSession, "retry-lease", now)
	retry, err := f.store.AuthorizeAttested(t.Context(), f.service, f.session, "local", "retry-lease", "fingerprint-retry-lease", domain.ScopeSession, MatchOptions{}, coverageType, coveragePayload, "operation", now.Add(time.Minute), now.Add(30*time.Second))
	if err != nil || !retry.Retry || retry.Conflict {
		t.Fatalf("retry=%#v err=%v", retry, err)
	}
	assertCovered(t, "retry", retry.Authorization, coverageWant{grantID: override.ID, scope: domain.ScopeSession, expiresAt: first.ExpiresAt, coveredBy: domain.ScopeSession, overridden: true})
	conflict, err := f.store.AuthorizeAttested(t.Context(), f.service, f.session, "local", "retry-lease", "changed", domain.ScopeSession, MatchOptions{}, coverageType, coveragePayload, "operation", now.Add(time.Minute), now.Add(30*time.Second))
	if err != nil || !conflict.Conflict || conflict.Authorization.Allowed {
		t.Fatalf("conflict=%#v err=%v", conflict, err)
	}
}

func TestAgentAskAuditMarksDeprecation(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	f := newCoverageFixture(t, t.TempDir(), now)
	f.grant(standingOption, standingOption, false, now)
	f.attested(f.session, domain.ScopeAgent, "audit-agent", now)
	f.legacy(f.session, domain.ScopeAgent, now)
	f.attested(f.session, domain.ScopeSession, "audit-session", now)
	rows, err := f.store.db.Query(`SELECT scope,reason FROM authorization_events WHERE decision='allow' ORDER BY rowid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var scope, reason string
		if err := rows.Scan(&scope, &reason); err != nil {
			t.Fatal(err)
		}
		got = append(got, scope+":"+reason)
	}
	want := []string{"agent:" + AgentScopeDeprecatedReason, "agent:" + AgentScopeDeprecatedReason, "session:"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events=%v want=%v", got, want)
	}
}

func TestSchemaSevenAddsAndBackfillsOverrideColumn(t *testing.T) {
	now := time.Unix(1_788_200_000, 0).UTC()
	t.Run("adds columns to a version 5 grants table", func(t *testing.T) {
		directory := t.TempDir()
		db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`CREATE TABLE grants (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  agent_id TEXT NOT NULL,
  session_fingerprint TEXT,
  service_id TEXT NOT NULL,
  scope TEXT NOT NULL CHECK (scope IN ('session','agent')),
  canonical_type TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  display_snapshot TEXT NOT NULL,
  starts_at INTEGER NOT NULL,
  expires_at INTEGER,
  approver TEXT NOT NULL,
  revoked_at INTEGER,
  revoked_by TEXT,
  revoke_reason TEXT
);
INSERT INTO grants(id,request_id,agent_id,service_id,scope,canonical_type,canonical_payload,display_snapshot,starts_at,approver) VALUES('legacy','request','agent-a','canary','agent','canary.read','{}','{}',1,'approver');
PRAGMA user_version=5;`); err != nil {
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		persistent, err := Open(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		defer persistent.Close()
		var version int
		var overrideOf string
		if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		if err := persistent.db.QueryRow(`SELECT override_of FROM grants WHERE id='legacy'`).Scan(&overrideOf); err != nil || overrideOf != "" {
			t.Fatalf("override_of=%q err=%v", overrideOf, err)
		}
	})
	t.Run("backfills only unambiguous overrides of finite requests", func(t *testing.T) {
		directory := t.TempDir()
		f := newCoverageFixture(t, directory, now)
		overrideFinite := f.grant(ttlOption(domain.ScopeSession, 600), standingOption, true, now)
		overrideStanding := f.grant(standingOption, standingOption, true, now)
		offeredStanding := f.grant(ttlOption(domain.ScopeAgent, 600), domain.Option{Label: "Standing", Scope: domain.ScopeAgent, Standing: true}, false, now)
		finite := f.grant(ttlOption(domain.ScopeAgent, 600), ttlOption(domain.ScopeAgent, 600), false, now)
		// Rewind to a version 6 database whose grants carry no override record.
		if _, err := f.store.db.Exec(`UPDATE grants SET override_of=''; PRAGMA user_version=6;`); err != nil {
			t.Fatal(err)
		}
		f.store.Close()
		persistent, err := Open(t.Context(), directory)
		if err != nil {
			t.Fatal(err)
		}
		defer persistent.Close()
		for id, want := range map[string]string{overrideFinite.ID: "finite", overrideStanding.ID: "", offeredStanding.ID: "", finite.ID: ""} {
			var got string
			if err := persistent.db.QueryRow(`SELECT override_of FROM grants WHERE id=?`, id).Scan(&got); err != nil || got != want {
				t.Fatalf("grant %s override_of=%q want=%q err=%v", id, got, want, err)
			}
		}
	})
}
