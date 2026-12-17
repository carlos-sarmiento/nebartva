package authority

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// approverRecorder is a channel adapter that records approver updates.
type approverRecorder struct {
	*fakeAdapter
	approvers []string
}

func (r *approverRecorder) SetApprovers(ids []string) { r.approvers = append([]string{}, ids...) }

func samplePolicyAuthority(t *testing.T) (*Authority, *store.Store, *config.Config, *approverRecorder, string) {
	t.Helper()
	raw, err := os.ReadFile("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	persistent, err := store.Open(t.Context(), filepath.Join(dir, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	recorder := &approverRecorder{fakeAdapter: &fakeAdapter{}}
	return New(cfg, persistent, recorder), persistent, cfg, recorder, path
}

func TestPolicyIsImportedValidatedAndAppliedLive(t *testing.T) {
	ctx := t.Context()
	a, persistent, cfg, recorder, path := samplePolicyAuthority(t)
	view, err := a.Policy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if view.Revision != 1 || !view.RequestAttestation || !view.Ikat || len(view.Policy.RequestSigners) != 2 || len(view.Policy.PrincipalIssuers) != 1 || !slices.Equal(view.Policy.IkatApproverUserIDs, []string{"synthetic-approver"}) {
		t.Fatalf("imported policy: %+v", view)
	}

	// Every save is validated as startup validates configuration.
	invalid := []struct {
		name, want string
		mutate     func(*config.Policy)
	}{
		{"bad signer key", "invalid public key (ML-DSA-65, or deprecated Ed25519)", func(p *config.Policy) { p.RequestSigners[0].PublicKeys = []string{"not-a-key"} }},
		{"unknown agent", `references unknown agent "ghost"`, func(p *config.Policy) { p.RequestSigners[0].AllowedAgents = []string{"ghost"} }},
		{"relay without service", "allow_relay requires a registered service", func(p *config.Policy) {
			p.RequestSigners = append(p.RequestSigners, config.RequestSignerConfig{ID: "nobody", Enabled: true, AllowRelay: true, PublicKeys: p.RequestSigners[0].PublicKeys, AllowedRuntimes: []string{"x"}})
		}},
		{"overlapping issuer prefix", "overlapping agent_id_prefix", func(p *config.Policy) {
			p.PrincipalIssuers = append(p.PrincipalIssuers, config.PrincipalIssuerConfig{ID: "other", Enabled: true, PublicKeys: p.PrincipalIssuers[0].PublicKeys, AgentIDPrefix: p.PrincipalIssuers[0].AgentIDPrefix, RuntimeID: "other"})
		}},
		{"no approvers", "approver_user_ids are required", func(p *config.Policy) { p.IkatApproverUserIDs = nil }},
		{"unknown excluded service", `unknown service "typo"`, func(p *config.Policy) { p.AuditExcludedEventServices = []string{"typo"} }},
		{"zero limit", "request bounds must be positive", func(p *config.Policy) { p.Requests.MaximumPayloadBytes = 0 }},
		{"timeout out of range", "validation_timeout must be whole seconds", func(p *config.Policy) { p.Requests.ValidationTimeoutSeconds = 2 }},
	}
	for _, c := range invalid {
		policy := view.Policy
		policy.RequestSigners = slices.Clone(policy.RequestSigners)
		policy.PrincipalIssuers = slices.Clone(policy.PrincipalIssuers)
		c.mutate(&policy)
		_, err := a.SavePolicy(ctx, policy, view.Revision, "operator")
		var refusal *PolicyInvalidError
		if !errors.As(err, &refusal) || !strings.Contains(refusal.Reason, c.want) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if current, _ := a.Policy(ctx); current.Revision != 1 {
		t.Fatal("a refused policy was stored")
	}

	next := view.Policy
	next.RequestSigners = slices.Clone(next.RequestSigners)
	next.RequestSigners[0].Enabled = false
	next.PrincipalIssuers = append(slices.Clone(next.PrincipalIssuers), config.PrincipalIssuerConfig{ID: "other", Enabled: true, PublicKeys: next.PrincipalIssuers[0].PublicKeys, AgentIDPrefix: "other.", RuntimeID: "other"})
	next.IkatApproverUserIDs = []string{" synthetic-approver ", "second-approver"}
	next.AuditExcludedEventServices = []string{"canary"}
	next.RejectAgentScopeChecks = true
	next.Requests.ValidationTimeoutSeconds = 12
	next.Requests.MaximumApprovalOptions = 3
	if _, err := a.SavePolicy(ctx, next, 0, "operator"); err == nil {
		t.Fatal("stale revision accepted")
	}
	revision, err := a.SavePolicy(ctx, next, view.Revision, "operator")
	if err != nil || revision != 2 {
		t.Fatalf("save: %d %v", revision, err)
	}
	// Live: signers, issuers, switches, limits and approvers changed without
	// recreating the authority.
	if signer, ok := a.LookupRequestSigner("local"); !ok || signer.Enabled {
		t.Fatal("signer change not live")
	}
	if len(a.principals.list()) != 2 {
		t.Fatal("issuer change not live")
	}
	if !a.cfg().Authorization.RejectAgentScopeChecks || a.cfg().Requests.MaximumApprovalOptions != 3 {
		t.Fatal("policy switches not live")
	}
	if bounds := a.validation.Limits(); bounds.Timeout != 12*time.Second || bounds.MaxOptions != 3 {
		t.Fatalf("callback limits not live: %+v", bounds)
	}
	if !slices.Equal(recorder.approvers, []string{"synthetic-approver", "second-approver"}) {
		t.Fatalf("approvers not live: %v", recorder.approvers)
	}
	// Saving the same policy again changes nothing.
	if again, err := a.SavePolicy(ctx, next, revision, "operator"); err != nil || again != revision {
		t.Fatalf("no-op save: %d %v", again, err)
	}

	// The stored policy survives restart; the unchanged YAML is ignored.
	fresh, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.Bootstrap(ctx, fresh, time.Now()); err != nil {
		t.Fatal(err)
	}
	restarted := New(fresh, persistent)
	if signer, _ := restarted.LookupRequestSigner("local"); signer.Enabled || !restarted.cfg().Authorization.RejectAgentScopeChecks {
		t.Fatal("YAML replaced the stored policy on restart")
	}
	_ = cfg
}

func TestAgentReferencedByASignerCannotBeDeleted(t *testing.T) {
	ctx := t.Context()
	a, _, _, _, _ := samplePolicyAuthority(t)
	if err := a.DeleteAgent(ctx, "agent-a", "operator"); !errors.Is(err, ErrAgentReferenced) {
		t.Fatalf("referenced agent: %v", err)
	}
	view, _ := a.Policy(ctx)
	policy := view.Policy
	policy.RequestSigners = slices.Clone(policy.RequestSigners)
	policy.RequestSigners[0].AllowedAgents = nil
	if _, err := a.SavePolicy(ctx, policy, view.Revision, "operator"); err != nil {
		t.Fatal(err)
	}
	if err := a.DeleteAgent(ctx, "agent-a", "operator"); errors.Is(err, ErrAgentReferenced) {
		t.Fatal("unreferenced agent still refused as referenced")
	}
}
