package store

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestDeleteAgentRefusesLiveStateThenRemovesHistory(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ctx := t.Context()
	ttl := int64(600)
	grant := f.seed("canary", &ttl, now)
	if _, release, err := f.store.ReleaseGrant(ctx, grant.ID, f.principal, now); err != nil || release == "" {
		t.Fatalf("release=%q err=%v", release, err)
	}
	if err := f.store.DeleteAgent(ctx, "agent-a", "operator", now); !errors.Is(err, ErrAgentEnabled) {
		t.Fatalf("enabled agent: %v", err)
	}
	if err := f.store.SetAgentEnabled(ctx, "agent-a", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DeleteAgent(ctx, "agent-a", "operator", now); !errors.Is(err, ErrAgentHasActiveGrants) {
		t.Fatalf("live grant: %v", err)
	}
	// Once the grant lapses, a still-pending request blocks the delete.
	later := now.Add(time.Hour)
	payload := json.RawMessage(`{"resource":"pending"}`)
	option := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}
	if _, _, err := f.store.CreateRequest(ctx, CreateRequestParams{
		Principal: f.principal, Service: domain.Service{ID: "canary"}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "pending", ServiceID: "canary", Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: &ttl},
		RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option}, DecisionNonce: "nonce-pending", Now: later, LifetimeSeconds: 600,
	}); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DeleteAgent(ctx, "agent-a", "operator", later); !errors.Is(err, ErrAgentHasPending) {
		t.Fatalf("pending request: %v", err)
	}
	// After the pending request lapses too, the agent and its history go.
	gone := later.Add(time.Hour)
	if err := f.store.DeleteAgent(ctx, "agent-a", "operator", gone); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM agents WHERE id='agent-a'`,
		`SELECT COUNT(*) FROM agent_keys WHERE agent_id='agent-a'`,
		`SELECT COUNT(*) FROM requests WHERE agent_id='agent-a'`,
		`SELECT COUNT(*) FROM grants WHERE agent_id='agent-a'`,
		`SELECT COUNT(*) FROM grant_release_requests WHERE agent_id='agent-a'`,
		`SELECT COUNT(*) FROM channel_notifications`,
	} {
		var n int
		if err := f.store.db.QueryRow(query).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s = %d, err=%v", query, n, err)
		}
	}
	if _, ok := f.store.LookupAgent("agent-a"); ok {
		t.Fatal("deleted agent still cached")
	}
	var metadata string
	if err := f.store.db.QueryRow(`SELECT metadata FROM audit_events WHERE event_type='agent.deleted' AND object_id='agent-a'`).Scan(&metadata); err != nil {
		t.Fatalf("no audit event: %v", err)
	}
	var removed map[string]int
	if json.Unmarshal([]byte(metadata), &removed) != nil || removed["requests"] != 2 || removed["grants"] != 1 || removed["release_requests"] != 1 {
		t.Fatalf("audit metadata %s", metadata)
	}
	if err := f.store.DeleteAgent(ctx, "agent-a", "operator", gone); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}

func TestDeleteAgentNeverRemovesIssuerPrincipals(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	if err := f.store.SetIssuedPrincipalEnabled(t.Context(), "issuer.session-1", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := f.store.DeleteAgent(t.Context(), "issuer.session-1", "operator", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("issuer principal: %v", err)
	}
}
