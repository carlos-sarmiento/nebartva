package authority

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

// ErrPolicyNotImported means startup has not stored the policy yet.
var ErrPolicyNotImported = errors.New("policy_not_imported")

// PolicyInvalidError carries the configuration validator's explanation of
// why a policy was refused. Validator messages never echo secret values.
type PolicyInvalidError struct{ Reason string }

func (e *PolicyInvalidError) Error() string { return "policy_invalid" }

// PolicyView is the operator policy with the configuration facts the UI
// needs to explain which sections apply.
type PolicyView struct {
	Revision int64         `json:"revision"`
	Policy   config.Policy `json:"policy"`
	// RequestAttestation and Ikat report whether the YAML holds the secrets
	// that request signers and Ikat approvers depend on.
	RequestAttestation bool `json:"request_attestation_configured"`
	Ikat               bool `json:"ikat_configured"`
}

func (a *Authority) Policy(ctx context.Context) (PolicyView, error) {
	policy, revision, found, err := a.store.Policy(ctx)
	if err != nil {
		return PolicyView{}, err
	}
	if !found {
		return PolicyView{}, ErrPolicyNotImported
	}
	cfg := a.cfg()
	return PolicyView{Revision: revision, Policy: normalizePolicy(policy), RequestAttestation: cfg.RequestAttestation != nil, Ikat: cfg.Channels.Ikat != nil}, nil
}

// SavePolicy validates policy as startup would, stores it when
// expectedRevision is current, and makes it effective at once. Saving an
// unchanged policy is a no-op that returns the current revision.
func (a *Authority) SavePolicy(ctx context.Context, policy config.Policy, expectedRevision int64, actor string) (int64, error) {
	a.policyMu.Lock()
	defer a.policyMu.Unlock()
	current, revision, found, err := a.store.Policy(ctx)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, ErrPolicyNotImported
	}
	policy = normalizePolicy(policy)
	agents, services, err := a.store.PolicyRegistry(ctx)
	if err != nil {
		return 0, err
	}
	next, err := a.cfg().WithPolicy(policy, agents, services)
	if err != nil {
		return 0, &PolicyInvalidError{Reason: err.Error()}
	}
	sections := changedPolicySections(normalizePolicy(current), policy)
	if len(sections) == 0 {
		if expectedRevision != revision {
			return 0, errors.New("policy_revision_conflict")
		}
		return revision, nil
	}
	saved, err := a.store.SavePolicy(ctx, policy, expectedRevision, sections, actor, a.now())
	if err != nil {
		return 0, err
	}
	a.install(next)
	return saved, nil
}

// normalizePolicy trims list entries and uses empty lists for absent ones,
// so equal policies compare equal and the stored document is canonical.
func normalizePolicy(p config.Policy) config.Policy {
	clean := func(values []string) []string {
		out := []string{}
		for _, value := range values {
			if value = strings.TrimSpace(value); value != "" {
				out = append(out, value)
			}
		}
		return out
	}
	signers := []config.RequestSignerConfig{}
	for _, signer := range p.RequestSigners {
		signer.ID = strings.TrimSpace(signer.ID)
		signer.PublicKeys = clean(signer.PublicKeys)
		signer.AllowedAgents = clean(signer.AllowedAgents)
		signer.AllowedRuntimes = clean(signer.AllowedRuntimes)
		signers = append(signers, signer)
	}
	issuers := []config.PrincipalIssuerConfig{}
	for _, issuer := range p.PrincipalIssuers {
		issuer.ID = strings.TrimSpace(issuer.ID)
		issuer.AgentIDPrefix = strings.TrimSpace(issuer.AgentIDPrefix)
		issuer.RuntimeID = strings.TrimSpace(issuer.RuntimeID)
		issuer.PublicKeys = clean(issuer.PublicKeys)
		issuers = append(issuers, issuer)
	}
	p.RequestSigners, p.PrincipalIssuers = signers, issuers
	p.IkatApproverUserIDs = clean(p.IkatApproverUserIDs)
	p.AuditExcludedEventServices = clean(p.AuditExcludedEventServices)
	return p
}

func changedPolicySections(before, after config.Policy) []string {
	var sections []string
	if !reflect.DeepEqual(before.RequestSigners, after.RequestSigners) {
		sections = append(sections, "request_signers")
	}
	if !reflect.DeepEqual(before.PrincipalIssuers, after.PrincipalIssuers) {
		sections = append(sections, "principal_issuers")
	}
	if !slices.Equal(before.IkatApproverUserIDs, after.IkatApproverUserIDs) {
		sections = append(sections, "ikat_approver_user_ids")
	}
	if !slices.Equal(before.AuditExcludedEventServices, after.AuditExcludedEventServices) {
		sections = append(sections, "audit_excluded_event_services")
	}
	if before.RejectAgentScopeChecks != after.RejectAgentScopeChecks {
		sections = append(sections, "reject_agent_scope_checks")
	}
	if before.Requests != after.Requests {
		sections = append(sections, "requests")
	}
	return sections
}

// agentReferencedBySigner reports whether a request signer still allows
// agentID. Deleting such an agent would leave a policy that startup rejects.
func (a *Authority) agentReferencedBySigner(agentID string) bool {
	cfg := a.cfg()
	if cfg.RequestAttestation == nil {
		return false
	}
	for _, signer := range cfg.RequestAttestation.Signers {
		if slices.Contains(signer.AllowedAgents, agentID) {
			return true
		}
	}
	return false
}
