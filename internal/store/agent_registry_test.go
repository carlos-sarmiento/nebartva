package store

import (
	"crypto"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

func TestLegacyAgentsBecomeDatabaseOwned(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	now := time.Now().UTC()
	oldKey := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	newKey := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))
	agent := config.AgentConfig{ID: "agent-a", Enabled: true, PublicKeys: []string{oldKey}}
	cfg := &config.Config{Agents: []config.AgentConfig{agent}, RequestAttestation: &config.RequestAttestationConfig{Signers: []config.RequestSignerConfig{{ID: "local", AllowedAgents: []string{"agent-a"}}}}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	// Model an upgrade from the previous binary, which did not persist YAML
	// agents. Recover existing public keys even without the old YAML section.
	if _, err := s.db.Exec(`DELETE FROM registry_imports; DELETE FROM operator_registrations WHERE kind='agent'`); err != nil {
		t.Fatal(err)
	}
	cfg.Agents = nil
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAgentEnabled(ctx, "agent-a", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIssuedPrincipalEnabled(ctx, "ilekun.existing", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	enabled, keys, found := s.LookupAgentKeys("agent-a")
	if !found || enabled || len(keys) != 1 || encodedKey(keys[0]) != oldKey {
		t.Fatal("restart lost keys or disabled state")
	}
	issued, found := s.LookupAgent("ilekun.existing")
	if !found || issued.Enabled || len(issued.Keys) != 0 {
		t.Fatal("issuer kill switch lost")
	}
	// A database key rotation wins over an obsolete YAML import and adding an
	// entry to that obsolete import does not register another agent.
	rotated := agent
	rotated.PublicKeys = []string{newKey}
	rotated.Enabled = false
	if err := s.SaveAgent(ctx, rotated, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	cfg.Agents = []config.AgentConfig{agent, {ID: "obsolete", Enabled: true, PublicKeys: []string{oldKey}}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	_, keys, _ = s.LookupAgentKeys("agent-a")
	if len(keys) != 1 || encodedKey(keys[0]) != newKey {
		t.Fatal("YAML undid database rotation")
	}
	if _, found := s.LookupAgent("obsolete"); found {
		t.Fatal("YAML imported again")
	}
	// The stored policy, not YAML, now holds the signer that references
	// agent-a; the operator removes it before deleting the agent.
	policy, revision, found, err := s.Policy(ctx)
	if err != nil || !found {
		t.Fatalf("policy not imported: %v", err)
	}
	policy.RequestSigners = nil
	if _, err := s.SavePolicy(ctx, policy, revision, []string{"request_signers"}, "operator", now); err != nil {
		t.Fatal(err)
	}
	cfg.RequestAttestation = nil
	if err := s.DeleteAgent(ctx, "agent-a", "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	if _, found := s.LookupAgent("agent-a"); found {
		t.Fatal("stale YAML resurrected deleted agent")
	}
}

func TestAgentImportRollsBackOnInvalidDatabaseReferences(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	cfg := &config.Config{Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{key}}}, RequestAttestation: &config.RequestAttestationConfig{Signers: []config.RequestSignerConfig{{ID: "local", AllowedAgents: []string{"missing"}}}}}
	if err := s.Bootstrap(t.Context(), cfg, time.Now()); err == nil {
		t.Fatal("unknown agent reference accepted")
	}
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM registry_imports`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed import committed marker: %d %v", count, err)
	}
	cfg.RequestAttestation.Signers[0].AllowedAgents = []string{"agent-a"}
	if err := s.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Once a policy is stored, YAML issuers are ignored, so a colliding YAML
	// prefix neither fails startup nor takes effect.
	cfg.Agents = nil
	cfg.PrincipalIssuers = []config.PrincipalIssuerConfig{{ID: "issuer", AgentIDPrefix: "agent-a"}}
	if err := s.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatalf("stale YAML issuer failed startup: %v", err)
	}
	if policy, _, _, _ := s.Policy(t.Context()); len(policy.PrincipalIssuers) != 0 {
		t.Fatal("stale YAML issuer took effect")
	}
	// A database from before the policy import still checks the YAML it is
	// about to import against the durable registry.
	if _, err := s.db.Exec(`DELETE FROM operator_policy`); err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(t.Context(), cfg, time.Now()); err == nil || !strings.Contains(err.Error(), "uses principal issuer") {
		t.Fatalf("database prefix collision accepted: %v", err)
	}
}

func encodedKey(key crypto.PublicKey) string {
	encoded, _ := signingkey.Encode(key)
	return encoded
}
