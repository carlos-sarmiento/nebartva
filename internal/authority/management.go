package authority

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

const (
	ManagementAuditRead      = "nebartva.audit.read"
	ManagementServicesRead   = "nebartva.services.read"
	ManagementServicesCreate = "nebartva.services.create"
	ManagementServicesManage = "nebartva.services.manage"
	ManagementGrantsManage   = "nebartva.grants.manage"
	ManagementAgentsRead     = "nebartva.agents.read"
	ManagementAgentsCreate   = "nebartva.agents.create"
	ManagementAgentsManage   = "nebartva.agents.manage"
)

var managementCapabilities = map[string]string{
	ManagementAuditRead:      "Read Nebartva audit, authorization, and request history.",
	ManagementServicesRead:   "Read Nebartva service registrations without credentials.",
	ManagementServicesCreate: "Register new Nebartva services and their credentials.",
	ManagementServicesManage: "Edit, rotate credentials, disable, archive, or delete Nebartva services.",
	ManagementGrantsManage:   "Inspect and immediately revoke grants owned by any agent or session, and deny pending access or release requests.",
	ManagementAgentsRead:     "Read registered agents and their public signing keys.",
	ManagementAgentsCreate:   "Register new agents with their public signing keys. Cannot change existing agents.",
	ManagementAgentsManage:   "Replace or rotate any other agent's public signing keys, and enable, disable, or delete agents.",
}

func ValidateManagementCapability(input domain.ValidationRequest) domain.ValidationResponse {
	summary, ok := managementCapabilities[input.Type]
	var payload map[string]json.RawMessage
	if !ok || json.Unmarshal(input.Payload, &payload) != nil || payload == nil || len(payload) != 0 || input.Requested.Validate() != nil {
		return domain.ValidationResponse{Valid: false, RejectionCode: "capability_invalid"}
	}
	return domain.ValidationResponse{Valid: true, CanonicalType: input.Type, CanonicalPayload: json.RawMessage(`{}`), RequestedOption: input.Requested, ApprovalOptions: []domain.Option{}, Display: domain.Display{Title: "Nebartva Management", Summary: summary}}
}
func (a *Authority) ManagementCallbackCredential(ctx context.Context, token string) bool {
	return a.store.ManagementCallbackCredential(ctx, token)
}

// AuthorizeManagement binds identity and the exact HTTP operation to a separate
// audience and a fresh grant. Replayed attestations never execute another effect.
func (a *Authority) AuthorizeManagement(ctx context.Context, token string, binding requestattestation.RequestBinding, capability string) (*requestattestation.VerifiedPrincipal, string, error) {
	if _, ok := managementCapabilities[capability]; !ok {
		return nil, "", errors.New("capability_invalid")
	}
	// Management is an agent surface: a service identity never manages
	// Nebartva. The type is read before verification; a forged type only
	// earns this refusal.
	if tokenType, err := requestattestation.TokenType(token); err == nil && tokenType == requestattestation.ServiceAttestationType {
		return nil, ErrServiceIdentityHTTPOnly.Error(), nil
	}
	service, err := a.store.Service(ctx, domain.ManagementServiceID)
	if err != nil {
		return nil, "", err
	}
	result, err := a.AuthorizeAttested(ctx, service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: binding, Capability: requestattestation.Capability{Type: capability, Payload: json.RawMessage(`{}`), Scope: domain.ScopeSession}, IncludePrincipal: true})
	if err != nil {
		return nil, "", err
	}
	if !result.Allowed {
		return nil, result.Reason, nil
	}
	if result.Retry {
		return nil, "request_replayed", nil
	}
	if result.Principal == nil {
		return nil, "", errors.New("authority_unavailable")
	}
	return result.Principal, "", nil
}

type ManagementServiceInput struct {
	ID               string   `json:"id"`
	ExpectedRevision int64    `json:"expected_revision,omitempty"`
	DisplayName      *string  `json:"display_name,omitempty"`
	Enabled          *bool    `json:"enabled,omitempty"`
	CallbackOrigin   *string  `json:"callback_origin,omitempty"`
	ServiceTokens    []string `json:"service_tokens,omitempty"`
	CallbackToken    string   `json:"callback_token,omitempty"`
	ExposeSessionID  *bool    `json:"expose_session_id,omitempty"`
	// ExposePrincipalOnDenial is accepted only for a relay service.
	ExposePrincipalOnDenial *bool `json:"expose_principal_on_denial,omitempty"`
	// ListAgents permits GET /v1/agents for the service.
	ListAgents *bool `json:"list_agents,omitempty"`
}
type CreatedServiceCredentials struct {
	ServiceToken  string `json:"service_token,omitempty"`
	CallbackToken string `json:"callback_token,omitempty"`
}

func (a *Authority) SaveManagedService(ctx context.Context, input ManagementServiceInput, create bool, actor string) (CreatedServiceCredentials, error) {
	var generated CreatedServiceCredentials
	if input.ID == domain.ManagementServiceID || input.ID == domain.AuthorityServiceID {
		return generated, errors.New("service_id_reserved")
	}
	registration := RegistrationInput{ID: input.ID, Create: create, Enabled: true, ServiceTokens: input.ServiceTokens, CallbackToken: input.CallbackToken, ExpectedRevision: input.ExpectedRevision, ExposeSessionID: input.ExposeSessionID, ExposePrincipalOnDenial: input.ExposePrincipalOnDenial, ListAgents: input.ListAgents}
	if !create {
		if input.ExpectedRevision < 1 {
			return generated, errors.New("expected_revision_required")
		}
		material, err := a.store.ServiceMaterial(ctx, input.ID)
		if err != nil {
			return generated, err
		}
		state, err := a.store.ServiceRegistration(ctx, input.ID)
		if err != nil {
			return generated, err
		}
		registration.Enabled = state.Enabled
		registration.DisplayName = material.DisplayName
		registration.CallbackOrigin = material.CallbackOrigin
	} else {
		secret := func() (string, error) {
			var b [32]byte
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			return base64.RawURLEncoding.EncodeToString(b[:]), nil
		}
		if len(registration.ServiceTokens) == 0 {
			token, err := secret()
			if err != nil {
				return generated, err
			}
			generated.ServiceToken = token
			registration.ServiceTokens = []string{token}
		}
		if registration.CallbackToken == "" {
			token, err := secret()
			if err != nil {
				return generated, err
			}
			generated.CallbackToken = token
			registration.CallbackToken = token
		}
	}
	if input.DisplayName != nil {
		registration.DisplayName = *input.DisplayName
	}
	if input.Enabled != nil {
		registration.Enabled = *input.Enabled
	}
	if input.CallbackOrigin != nil {
		registration.CallbackOrigin = *input.CallbackOrigin
	}
	err := a.saveRegistrationAs(ctx, "service", registration, "agent", actor)
	if err != nil {
		return CreatedServiceCredentials{}, err
	}
	return generated, nil
}
func (a *Authority) ManagedService(ctx context.Context, id string) (store.ServiceRegistration, error) {
	return a.store.ServiceRegistration(ctx, id)
}
func (a *Authority) ManagedServices(ctx context.Context, q store.HistoryQuery) (store.AuthorizationPage, error) {
	return a.store.ServiceRegistrations(ctx, q)
}
func (a *Authority) ManagementAudit(ctx context.Context, log string, q store.HistoryQuery) (store.AuthorizationPage, error) {
	switch log {
	case "audit":
		return a.store.AuditHistory(ctx, q)
	case "authorizations":
		return a.store.AuthorizationHistory(ctx, store.AuthorizationFilter{HistoryQuery: q})
	case "requests":
		return a.store.RequestHistory(ctx, store.RequestFilter{HistoryQuery: q, Now: a.now()})
	}
	return store.AuthorizationPage{}, errors.New("audit_log_invalid")
}
func (a *Authority) ManagedGrants(ctx context.Context, q store.HistoryQuery) (store.AuthorizationPage, error) {
	return a.store.GrantHistory(ctx, q, a.now())
}
func (a *Authority) ManagedRequests(ctx context.Context, q store.HistoryQuery) (store.AuthorizationPage, error) {
	return a.store.RequestHistory(ctx, store.RequestFilter{HistoryQuery: q, Now: a.now()})
}
func (a *Authority) RevokeManagedGrants(ctx context.Context, sel store.ManagementSelector, actor, reason string) (int, error) {
	n, err := a.store.RevokeGrants(ctx, sel, actor, reason, a.now())
	if err == nil && n > 0 {
		a.kickRevocationNotifications(ctx)
	}
	return n, err
}
func (a *Authority) settleManagementDenials(ctx context.Context, denied store.DeniedRequests, actor string) {
	for _, r := range denied.Requests {
		if adapter := a.channels[r.Channel.Adapter]; adapter != nil && r.MessageReference != "" {
			_ = adapter.Settle(ctx, r, "denied", actor)
		}
	}
	for _, r := range denied.Releases {
		if adapter := a.channels[r.Channel.Adapter]; adapter != nil && r.MessageReference != "" {
			_ = adapter.SettleRelease(ctx, r, "denied", actor)
		}
	}
}
func (a *Authority) DenyManagedRequests(ctx context.Context, sel store.ManagementSelector, kind, actor, reason string) (int, int, error) {
	denied, err := a.store.DenyRequests(ctx, sel, kind, actor, reason, a.now())
	if err != nil {
		return 0, 0, err
	}
	a.settleManagementDenials(ctx, denied, actor)
	return len(denied.Requests), len(denied.Releases), nil
}
func (a *Authority) ManageServiceLifecycle(ctx context.Context, action, id string, revision int64, actor string) (map[string]any, error) {
	if id == domain.AuthorityServiceID || id == domain.ManagementServiceID {
		return nil, errors.New("service_id_reserved")
	}
	if revision < 1 {
		return nil, errors.New("expected_revision_required")
	}
	switch action {
	case "disable", "enable":
		err := a.store.SetServiceEnabledAs(ctx, id, action == "enable", "agent", actor, revision, a.now())
		return map[string]any{"enabled": action == "enable"}, err
	case "delete":
		err := a.deleteService(ctx, id, revision, "agent", actor)
		return map[string]any{"deleted": true}, err
	case "archive":
		denied, n, err := a.store.ArchiveService(ctx, id, revision, actor, a.now())
		if err != nil {
			return nil, err
		}
		// Archiving disabled the service's identity, if it had one.
		if err := a.refreshServiceIdentities(ctx); err != nil {
			return nil, err
		}
		a.settleManagementDenials(ctx, denied, actor)
		a.kickRevocationNotifications(ctx)
		return map[string]any{"archived": true, "revoked_grants": n, "denied_requests": len(denied.Requests), "denied_releases": len(denied.Releases)}, nil
	}
	return nil, errors.New("action_invalid")
}

// DeleteService removes a disabled service as a human operator, preserving audit history.
func (a *Authority) DeleteService(ctx context.Context, id string, revision int64, actor string) error {
	return a.deleteService(ctx, id, revision, "human", actor)
}

func (a *Authority) deleteService(ctx context.Context, id string, revision int64, actorType, actor string) error {
	if id == domain.AuthorityServiceID || id == domain.ManagementServiceID {
		return errors.New("service_id_reserved")
	}
	// Configuration still references signer inbound services and audit exclusions.
	// Deleting one would make the next startup invalid; archive/disable is safe.
	for _, excluded := range a.cfg().Audit.ExcludedEventServices {
		if excluded == id {
			return errors.New("service_still_referenced")
		}
	}
	if a.cfg().RequestAttestation != nil {
		for _, signer := range a.cfg().RequestAttestation.Signers {
			if signer.AllowRelay && signer.ID == id {
				return errors.New("service_still_referenced")
			}
		}
	}

	if revision < 1 {
		return errors.New("expected_revision_required")
	}
	if err := a.store.DeleteServiceAs(ctx, id, revision, actorType, actor, a.now()); err != nil {
		return err
	}
	return a.refreshServiceIdentities(ctx)
}

// ManagementAgentInput creates or edits a registered agent. On an edit,
// omitted fields keep their stored value and expected_etag is required.
type ManagementAgentInput struct {
	ID           string   `json:"id"`
	ExpectedETag string   `json:"expected_etag,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
	PublicKeys   []string `json:"public_keys,omitempty"`
}

// ErrAgentSelfManagement refuses a management agent changing its own
// registration: a caller could otherwise swap in keys it controls, or lock
// itself out, under a grant approved for managing other agents.
var ErrAgentSelfManagement = errors.New("agent_self_management")

func (a *Authority) ManagedAgent(ctx context.Context, id string) (store.AgentRegistration, error) {
	return a.store.AgentRegistration(ctx, id)
}
func (a *Authority) ManagedAgents(ctx context.Context, q store.HistoryQuery) (store.AuthorizationPage, error) {
	return a.store.AgentRegistrations(ctx, q)
}

// ManagedAgentSave is the saved registration and what the save took away.
type ManagedAgentSave struct {
	Agent          store.AgentRegistration `json:"agent"`
	RevokedGrants  int                     `json:"revoked_grants"`
	DeniedRequests int                     `json:"denied_requests"`
	DeniedReleases int                     `json:"denied_releases"`
}

// SaveManagedAgent registers (create) or edits an agent for a management agent.
// Issuer-prefixed and issuer-matched IDs are refused like in the operator
// editor; an agent may never edit itself. An edit that adds a key revokes the
// agent's live grants and denies its pending requests in the same transaction,
// so a key enrolled by a manager never inherits access approved for the agent.
func (a *Authority) SaveManagedAgent(ctx context.Context, input ManagementAgentInput, create bool, actor string) (ManagedAgentSave, error) {
	if input.ID == actor {
		return ManagedAgentSave{}, ErrAgentSelfManagement
	}
	registration := RegistrationInput{ID: input.ID, Create: create, Enabled: true, PublicKeys: input.PublicKeys}
	if !create {
		if input.ExpectedETag == "" {
			return ManagedAgentSave{}, errors.New("expected_etag_required")
		}
		if !registrationID.MatchString(input.ID) {
			return ManagedAgentSave{}, errors.New("invalid_id")
		}
		current, err := a.store.AgentRegistration(ctx, input.ID)
		if err != nil {
			return ManagedAgentSave{}, err
		}
		registration.Enabled = current.Enabled
		if input.PublicKeys == nil {
			registration.PublicKeys = current.PublicKeys
		}
	}
	if input.Enabled != nil {
		registration.Enabled = *input.Enabled
	}
	outcome, err := a.saveAgentAs(ctx, registration, "agent", actor, input.ExpectedETag)
	if err != nil {
		return ManagedAgentSave{}, err
	}
	saved, err := a.store.AgentRegistration(ctx, input.ID)
	if err != nil {
		return ManagedAgentSave{}, err
	}
	return ManagedAgentSave{Agent: saved, RevokedGrants: outcome.RevokedGrants, DeniedRequests: len(outcome.Denied.Requests), DeniedReleases: len(outcome.Denied.Releases)}, nil
}

// ManageAgentLifecycle enables, disables, or deletes another registered agent.
func (a *Authority) ManageAgentLifecycle(ctx context.Context, action, id, expectedETag, actor string) (map[string]any, error) {
	if id == actor {
		return nil, ErrAgentSelfManagement
	}
	if !registrationID.MatchString(id) {
		return nil, errors.New("invalid_id")
	}
	if expectedETag == "" {
		return nil, errors.New("expected_etag_required")
	}
	switch action {
	case "enable", "disable":
		if err := a.store.SetAgentEnabledAs(ctx, id, action == "enable", "agent", actor, expectedETag, a.now()); err != nil {
			return nil, err
		}
		current, err := a.store.AgentRegistration(ctx, id)
		if err != nil {
			return nil, err
		}
		return map[string]any{"enabled": current.Enabled, "etag": current.ETag}, nil
	case "delete":
		if a.agentReferencedBySigner(id) {
			return nil, ErrAgentReferenced
		}
		if err := a.store.DeleteAgentAs(ctx, id, "agent", actor, expectedETag, a.now()); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true}, nil
	}
	return nil, errors.New("action_invalid")
}
