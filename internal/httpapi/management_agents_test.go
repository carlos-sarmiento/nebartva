package httpapi

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestManagementAgentRegistrationLifecycle(t *testing.T) {
	m := newManagementMCP(t)
	juniper := encodedPublic(testKey("juniper"))
	rotated := encodedPublic(testKey("juniper-rotated"))

	if result, failed := m.manage("create_agent", map[string]any{"id": "juniper", "public_keys": []string{juniper}}); !failed || result["error"] != "nebartva_grant_required" || result["type"] != authority.ManagementAgentsCreate {
		t.Fatalf("create without grant: %v", result)
	}
	m.managementGrant(authority.ManagementAgentsCreate)
	for _, bad := range []struct {
		args map[string]any
		code string
	}{
		{map[string]any{"id": "juniper"}, "invalid_arguments"},
		{map[string]any{"id": "juniper", "public_keys": []string{}}, "public_keys_required"},
		{map[string]any{"id": "juniper", "public_keys": []string{"not-a-key"}}, "invalid_public_key"},
		{map[string]any{"id": "Juniper!", "public_keys": []string{juniper}}, "invalid_id"},
		{map[string]any{"id": "ikat.juniper", "public_keys": []string{juniper}}, "invalid_id"},
		{map[string]any{"id": "juniper", "public_keys": []string{juniper}, "expected_etag": "x"}, "invalid_arguments"},
		{map[string]any{"id": "agent-a", "public_keys": []string{juniper}}, "agent_self_management"},
	} {
		if result, failed := m.manage("create_agent", bad.args); !failed || result["error"] != bad.code {
			t.Fatalf("create %v: want %s, got %v", bad.args, bad.code, result)
		}
	}
	created, failed := m.manage("create_agent", map[string]any{"id": "juniper", "public_keys": []string{juniper}})
	if failed || created["saved"] != true {
		t.Fatalf("create: %v", created)
	}
	if enabled, keys, found := m.persistent.LookupAgentKeys("juniper"); !found || !enabled || len(keys) != 1 || !signingkey.Equal(keys[0], testKey("juniper").Public()) {
		t.Fatal("created agent cannot sign: keys not live")
	}
	if result, failed := m.manage("create_agent", map[string]any{"id": "juniper", "public_keys": []string{rotated}}); !failed || result["error"] != "agent_exists" {
		t.Fatalf("create overwrote an existing agent: %v", result)
	}
	// Create does not imply read or manage.
	if result, failed := m.manage("get_agent", map[string]any{"id": "juniper"}); !failed || result["type"] != authority.ManagementAgentsRead {
		t.Fatalf("create implied read: %v", result)
	}
	if result, failed := m.manage("update_agent", map[string]any{"id": "juniper", "expected_etag": "x"}); !failed || result["type"] != authority.ManagementAgentsManage {
		t.Fatalf("create implied manage: %v", result)
	}

	m.managementGrant(authority.ManagementAgentsRead)
	view, failed := m.manage("get_agent", map[string]any{"id": "juniper"})
	if failed || view["enabled"] != true || len(view["public_keys"].([]any)) != 1 || view["etag"] == "" {
		t.Fatalf("get: %v", view)
	}
	listed, failed := m.manage("list_agents", map[string]any{})
	if failed || len(listed["items"].([]any)) != 2 {
		t.Fatalf("list: %v", listed)
	}
	etag := view["etag"].(string)

	m.managementGrant(authority.ManagementAgentsManage)
	if result, failed := m.manage("update_agent", map[string]any{"id": "juniper", "public_keys": []string{juniper, rotated}}); !failed || result["error"] != "invalid_arguments" && result["error"] != "expected_etag_required" {
		t.Fatalf("edit without etag: %v", result)
	}
	if result, failed := m.manage("update_agent", map[string]any{"id": "agent-a", "expected_etag": etag, "public_keys": []string{rotated}}); !failed || result["error"] != "agent_self_management" {
		t.Fatalf("self rotation: %v", result)
	}
	if result, failed := m.manage("disable_agent", map[string]any{"id": "agent-a", "expected_etag": etag}); !failed || result["error"] != "agent_self_management" {
		t.Fatalf("self disable: %v", result)
	}
	// Rotation overlap: both keys active, enabled preserved.
	updated, failed := m.manage("update_agent", map[string]any{"id": "juniper", "expected_etag": etag, "public_keys": []string{juniper, rotated}})
	if failed {
		t.Fatalf("rotate: %v", updated)
	}
	saved := updated["agent"].(map[string]any)
	if saved["enabled"] != true || len(saved["public_keys"].([]any)) != 2 || saved["etag"] == etag {
		t.Fatalf("rotate result: %v", saved)
	}
	if result, failed := m.manage("update_agent", map[string]any{"id": "juniper", "expected_etag": etag, "public_keys": []string{rotated}}); !failed || result["error"] != "agent_etag_conflict" {
		t.Fatalf("stale rotate: %v", result)
	}
	etag = saved["etag"].(string)
	updated, failed = m.manage("update_agent", map[string]any{"id": "juniper", "expected_etag": etag, "public_keys": []string{rotated}})
	if failed {
		t.Fatalf("finish rotation: %v", updated)
	}
	etag = updated["agent"].(map[string]any)["etag"].(string)
	if _, keys, _ := m.persistent.LookupAgentKeys("juniper"); len(keys) != 1 || !signingkey.Equal(keys[0], testKey("juniper-rotated").Public()) {
		t.Fatal("old key still live after rotation")
	}

	if result, failed := m.manage("delete_agent", map[string]any{"id": "juniper", "expected_etag": etag}); !failed || result["error"] != "agent_enabled" {
		t.Fatalf("delete enabled: %v", result)
	}
	disabled, failed := m.manage("disable_agent", map[string]any{"id": "juniper", "expected_etag": etag})
	if failed || disabled["enabled"] != false {
		t.Fatalf("disable: %v", disabled)
	}
	if enabled, _, _ := m.persistent.LookupAgentKeys("juniper"); enabled {
		t.Fatal("disabled agent still live")
	}
	if result, failed := m.manage("delete_agent", map[string]any{"id": "juniper", "expected_etag": etag}); !failed || result["error"] != "agent_etag_conflict" {
		t.Fatalf("stale delete: %v", result)
	}
	if result, failed := m.manage("delete_agent", map[string]any{"id": "juniper", "expected_etag": disabled["etag"]}); failed || result["deleted"] != true {
		t.Fatalf("delete: %v", result)
	}
	if _, _, found := m.persistent.LookupAgentKeys("juniper"); found {
		t.Fatal("deleted agent still registered")
	}
	if result, failed := m.manage("get_agent", map[string]any{"id": "juniper"}); !failed || result["error"] != "not_found" {
		t.Fatalf("get deleted: %v", result)
	}

	page, err := m.authority.ManagementAudit(m.t.Context(), "audit", store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "object", Values: []string{"juniper"}}}})
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]int{}
	for _, item := range page.Items {
		if item["actor_type"] != "agent" || item["actor_id"] != "agent-a" {
			t.Fatalf("agent change not attributed to the calling agent: %v", item)
		}
		events[item["event_type"].(string)]++
	}
	if events["agent.registration_saved"] != 3 || events["agent.state_changed"] != 1 || events["agent.deleted"] != 1 {
		t.Fatalf("audit events: %v", events)
	}
	raw, _ := json.Marshal(page.Items)
	if !strings.Contains(string(raw), rotated) {
		t.Fatal("audit does not record the saved public keys")
	}
}

func TestManagementAgentToolsDoNotTouchIssuerPrincipalsOrSigners(t *testing.T) {
	m := newManagementMCP(t)
	m.managementGrant(authority.ManagementAgentsRead)
	m.managementGrant(authority.ManagementAgentsManage)
	if result, failed := m.manage("get_agent", map[string]any{"id": "ikat.someone"}); !failed || result["error"] != "not_found" {
		t.Fatalf("issuer principal read as registration: %v", result)
	}
	if result, failed := m.manage("disable_agent", map[string]any{"id": "ikat.someone", "expected_etag": "x"}); !failed || result["error"] != "invalid_id" {
		t.Fatalf("issuer principal disabled via agent tool: %v", result)
	}
}

// grantFor approves a standing agent-scoped grant for agentID on service inventory.
func (m *attestedMCP) grantFor(agentID string, approve bool) {
	m.t.Helper()
	now := time.Now().UTC()
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	nonce := m.jti()
	service, err := m.persistent.Service(m.t.Context(), "inventory")
	if err != nil {
		m.t.Fatal(err)
	}
	principal := identity.Principal{AgentID: agentID, SessionFingerprint: identity.Fingerprint(m.server.config.FingerprintKey(), agentID+"-session")}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "inventory.read", CanonicalPayload: json.RawMessage(`{}`), RequestedOption: option, Display: domain.Display{Title: "Test", Summary: "Test"}}
	request, _, err := m.persistent.CreateRequest(m.t.Context(), store.CreateRequestParams{Principal: principal, Service: service, Origin: "agent", Channel: domain.Channel{Adapter: "operator", Target: "ui"}, Input: domain.GrantRequestInput{Purpose: "Rotation test " + nonce, ServiceID: "inventory", Type: "inventory.read"}, RawPayload: []byte(`{}`), Requested: option, CanonicalPayload: []byte(`{}`), Validation: validation, DecisionNonce: nonce, Now: now, LifetimeSeconds: 3600})
	if err != nil {
		m.t.Fatal(err)
	}
	if !approve {
		return
	}
	if _, grant, err := m.persistent.Decide(m.t.Context(), request.ID, nonce, "human-approver", option, true, now); err != nil || grant == nil {
		m.t.Fatalf("grant %v %v", grant, err)
	}
}

func (m *attestedMCP) liveGrants(agentID string) int {
	m.t.Helper()
	page, err := m.authority.ManagedGrants(m.t.Context(), store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "agent", Values: []string{agentID}}, {Field: "status", Values: []string{"active"}}}})
	if err != nil {
		m.t.Fatal(err)
	}
	return len(page.Items)
}

// A manager that enrolls its own key on another agent must not inherit that
// agent's approved access: adding a key revokes the agent's grants and denies
// its pending requests; removing keys or toggling enabled does not.
func TestManagementAgentKeyAdditionRevokesTargetAccess(t *testing.T) {
	m := newManagementMCP(t)
	victim, victimSecond, attacker := encodedPublic(testKey("ops")), encodedPublic(testKey("ops-2")), encodedPublic(testKey("attacker"))
	if _, err := m.persistent.SaveAgentAs(t.Context(), config.AgentConfig{ID: "ops", Enabled: true, PublicKeys: []string{victim, victimSecond}}, true, "human", "operator", "", time.Now()); err != nil {
		t.Fatal(err)
	}
	m.grantFor("ops", true)
	m.grantFor("ops", false)
	if m.liveGrants("ops") != 1 {
		t.Fatal("setup: privileged agent has no live grant")
	}
	m.managementGrant(authority.ManagementAgentsRead)
	m.managementGrant(authority.ManagementAgentsManage)
	etag := func() string {
		view, failed := m.manage("get_agent", map[string]any{"id": "ops"})
		if failed {
			t.Fatalf("get: %v", view)
		}
		return view["etag"].(string)
	}

	// Removing a key and toggling enabled keep the agent's access.
	if result, failed := m.manage("update_agent", map[string]any{"id": "ops", "expected_etag": etag(), "public_keys": []string{victim}}); failed || result["revoked_grants"] != float64(0) || result["denied_requests"] != float64(0) {
		t.Fatalf("key removal: %v", result)
	}
	if result, failed := m.manage("update_agent", map[string]any{"id": "ops", "expected_etag": etag(), "enabled": true}); failed || result["revoked_grants"] != float64(0) {
		t.Fatalf("enabled-only edit: %v", result)
	}
	if m.liveGrants("ops") != 1 {
		t.Fatal("removing a key revoked access")
	}

	// Adding a key, even alongside the existing one, revokes and denies.
	result, failed := m.manage("update_agent", map[string]any{"id": "ops", "expected_etag": etag(), "public_keys": []string{victim, attacker}})
	// The revocation starts a background delivery worker that writes to the
	// database; wait for it so the writes below never race it (SQLITE_BUSY).
	m.authority.WaitRevocationNotifications()
	if failed || result["revoked_grants"] != float64(1) || result["denied_requests"] != float64(1) {
		t.Fatalf("key addition: %v", result)
	}
	if m.liveGrants("ops") != 0 {
		t.Fatal("added key inherited the agent's live grant")
	}
	pending, err := m.authority.ManagedRequests(t.Context(), store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "agent", Values: []string{"ops"}}, {Field: "status", Values: []string{"pending"}}}})
	if err != nil || len(pending.Items) != 0 {
		t.Fatalf("pending request survived key addition: %v %v", pending.Items, err)
	}
	audit, err := m.authority.ManagementAudit(t.Context(), "audit", store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "event", Values: []string{"grant.revoked"}}}})
	if err != nil || len(audit.Items) != 1 || audit.Items[0]["actor_id"] != "agent-a" || audit.Items[0]["actor_type"] != "agent" {
		t.Fatalf("revocation not audited under the manager: %v %v", audit.Items, err)
	}

	// The operator editor (a human) keeps its behavior: no automatic revocation.
	m.grantFor("ops", true)
	outcome, err := m.persistent.SaveAgentAs(t.Context(), config.AgentConfig{ID: "ops", Enabled: true, PublicKeys: []string{victim, attacker, victimSecond}}, false, "human", "operator", "", time.Now())
	if err != nil || !outcome.KeysAdded || outcome.RevokedGrants != 0 || m.liveGrants("ops") != 1 {
		t.Fatalf("human save: %+v %v", outcome, err)
	}
}
