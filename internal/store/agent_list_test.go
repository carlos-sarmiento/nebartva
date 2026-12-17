package store

import (
	"database/sql"
	"encoding/base64"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func agentListConfig() *config.Config {
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	return &config.Config{
		Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))},
		Agents: []config.AgentConfig{
			{ID: "agent-b", Enabled: true, PublicKeys: []string{key}},
			{ID: "agent-a", Enabled: true, PublicKeys: []string{key}},
		},
		Services: []config.ServiceConfig{
			{ID: "ilekun", DisplayName: "Ilekun", Enabled: true, ServiceTokens: []config.Secret{"ilekun-token"}, CallbackOrigin: "https://ilekun.test", ValidationCallbackToken: "ilekun-callback", ListAgents: true},
			{ID: "other", DisplayName: "Other", Enabled: true, ServiceTokens: []config.Secret{"other-token"}, CallbackOrigin: "https://other.test", ValidationCallbackToken: "other-callback"},
		},
	}
}

// AgentList is what GET /v1/agents answers with: every ordinary agent ordered
// by ID with its enabled state, a disabled agent still present, and no
// principal-issuer principal, whose dotted ID is not a registration.
func TestAgentListExcludesIssuedPrincipalsAndIncludesDisabled(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_793_900_000, 0).UTC()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, agentListConfig(), now); err != nil {
		t.Fatal(err)
	}
	// A principal-issuer principal is a keyless agents row with a dotted ID.
	if err := persistent.SetIssuedPrincipalEnabled(ctx, "ilekun.bearer-1", true, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.SetAgentEnabled(ctx, "agent-a", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	agents, err := persistent.AgentList(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []AgentListEntry{{ID: "agent-a", Enabled: false}, {ID: "agent-b", Enabled: true}}
	if len(agents) != len(want) {
		t.Fatalf("agents=%#v want %#v", agents, want)
	}
	for i := range want {
		if agents[i] != want[i] {
			t.Fatalf("agents[%d]=%#v want %#v", i, agents[i], want[i])
		}
	}
	for _, agent := range agents {
		if strings.Contains(agent.ID, ".") {
			t.Fatalf("issued principal leaked into the agent list: %#v", agent)
		}
	}
	// The operator snapshot lists exactly the same agent IDs.
	snapshot, err := persistent.OperatorSnapshot(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	snapshotIDs := []string{}
	for _, row := range snapshot.Agents {
		snapshotIDs = append(snapshotIDs, row["id"].(string))
	}
	if strings.Join(snapshotIDs, ",") != "agent-a,agent-b" {
		t.Fatalf("snapshot agents=%v, want the same set as AgentList", snapshotIDs)
	}
}

// Schema 14 adds services.list_agents to a schema 13 database with every
// existing service left without the permission, and saving it persists the row,
// the sealed material, the management read, and the operator snapshot, audited
// only when it actually changes.
func TestSchemaFourteenAddsListAgents(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_793_900_000, 0).UTC()
	directory := t.TempDir()
	persistent, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.Bootstrap(ctx, agentListConfig(), now); err != nil {
		t.Fatal(err)
	}
	persistent.Close()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`ALTER TABLE services DROP COLUMN list_agents`, `PRAGMA user_version=13`} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	raw.Close()
	persistent, err = Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	var version, permitted, columns int
	if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='list_agents'`).Scan(&columns); err != nil || columns != 1 {
		t.Fatalf("columns=%d err=%v", columns, err)
	}
	// The added column defaults off for every existing row.
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM services WHERE list_agents<>0`).Scan(&permitted); err != nil || permitted != 0 {
		t.Fatalf("permitted=%d err=%v", permitted, err)
	}
	if _, err := persistent.db.Exec(`UPDATE services SET list_agents=2 WHERE id='other'`); err == nil {
		t.Fatal("flag accepts a non-boolean")
	}
	if err := persistent.Bootstrap(ctx, agentListConfig(), now); err != nil {
		t.Fatal(err)
	}
	audits := func(s *Store) int {
		t.Helper()
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.agent_list_permission_changed' AND object_id='other'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	if got := audits(persistent); got != 0 {
		t.Fatalf("bootstrap audited the permission: %d", got)
	}
	registration, err := persistent.ServiceRegistration(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	material, err := persistent.ServiceMaterial(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	material.ListAgents = true
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", registration.Revision, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.AuthenticateService(ctx, "other-token")
	if err != nil || !service.ListAgents {
		t.Fatalf("service=%#v err=%v", service, err)
	}
	if stored, err := persistent.ServiceMaterial(ctx, "other"); err != nil || !stored.ListAgents {
		t.Fatalf("material=%v err=%v", stored.ListAgents, err)
	}
	if registration, err = persistent.ServiceRegistration(ctx, "other"); err != nil || !registration.ListAgents {
		t.Fatalf("registration=%#v err=%v", registration, err)
	}
	if got := audits(persistent); got != 1 {
		t.Fatalf("audits=%d", got)
	}
	// An unchanged save is not another permission change.
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", 0, now); err != nil {
		t.Fatal(err)
	}
	if got := audits(persistent); got != 1 {
		t.Fatalf("unchanged save audited: %d", got)
	}
	snapshot, err := persistent.OperatorSnapshot(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range snapshot.Services {
		if row["id"] == "other" {
			found = row["list_agents"] == true
		}
	}
	if !found {
		t.Fatalf("snapshot lacks the permission: %#v", snapshot.Services)
	}
	page, err := persistent.ServiceRegistrations(ctx, HistoryQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	// Both services that hold the permission report it; ilekun keeps the one
	// its own registration was configured with.
	wantPermission := map[string]bool{"ilekun": true, "other": true}
	if len(page.Items) != len(wantPermission) {
		t.Fatalf("service listing=%#v", page.Items)
	}
	for _, item := range page.Items {
		id, _ := item["id"].(string)
		if item["list_agents"] != wantPermission[id] {
			t.Fatalf("service listing permission: %#v", item)
		}
	}
	persistent.Close()

	// Durable material keeps the permission across a restart whose YAML
	// does not set it.
	persistent, err = Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, agentListConfig(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if service, err := persistent.AuthenticateService(ctx, "other-token"); err != nil || !service.ListAgents {
		t.Fatalf("restart cleared the permission: %#v %v", service, err)
	}
}
