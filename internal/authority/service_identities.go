package authority

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// serviceIdentities caches the registered service identities for request
// verification. It is replaced whole after every change, so a disabled
// principal or a removed key stops verifying on the next request.
type serviceIdentities struct {
	current atomic.Pointer[map[string]requestattestation.ServiceIdentity]
}

func (s *serviceIdentities) LookupServiceIdentity(principalID string) (requestattestation.ServiceIdentity, bool) {
	current := s.current.Load()
	if current == nil {
		return requestattestation.ServiceIdentity{}, false
	}
	principal, ok := (*current)[principalID]
	return principal, ok
}

// refreshServiceIdentities reloads the cache from the store.
func (a *Authority) refreshServiceIdentities(ctx context.Context) error {
	if a.store == nil {
		empty := map[string]requestattestation.ServiceIdentity{}
		a.services.current.Store(&empty)
		return nil
	}
	items, err := a.store.ServiceIdentities(ctx)
	if err != nil {
		return err
	}
	next := make(map[string]requestattestation.ServiceIdentity, len(items))
	for _, item := range items {
		principal := requestattestation.ServiceIdentity{Enabled: item.Enabled, Keys: map[string]*mldsa.PublicKey{}}
		for _, encoded := range item.PublicKeys {
			key, err := requestattestation.ParseServicePublicKey(encoded)
			if err != nil {
				continue
			}
			principal.Keys[requestattestation.ServiceKeyID(key)] = key
		}
		next[item.ID] = principal
	}
	a.services.current.Store(&next)
	return nil
}

// isServiceIdentity reports whether agentID is a registered service identity.
func (a *Authority) isServiceIdentity(agentID string) bool {
	_, ok := a.services.LookupServiceIdentity(agentID)
	return ok
}

// ServiceIdentityInput creates or edits a service identity. On an edit,
// omitted fields keep their stored value and expected_etag is required.
type ServiceIdentityInput struct {
	ID           string   `json:"id"`
	ExpectedETag string   `json:"expected_etag,omitempty"`
	Enabled      *bool    `json:"enabled,omitempty"`
	PublicKeys   []string `json:"public_keys,omitempty"`
}

// ServiceIdentitySave is the saved registration and what the save took away.
type ServiceIdentitySave struct {
	ServiceIdentity store.ServiceIdentityRegistration `json:"service_identity"`
	KeyIDs          []string                          `json:"key_ids"`
	RevokedGrants   int                               `json:"revoked_grants"`
	DeniedRequests  int                               `json:"denied_requests"`
	DeniedReleases  int                               `json:"denied_releases"`
}

var (
	ErrServiceIdentityID  = errors.New("invalid_service_identity_id")
	ErrServiceIdentityKey = errors.New("invalid_public_key")
	// ErrServiceIdentityHTTPOnly refuses a service identity on an agent
	// surface (the authority MCP and management MCP). It carries the same
	// reason the attested endpoints use to refuse a service identity's
	// include_session_id.
	ErrServiceIdentityHTTPOnly = errors.New(requestattestation.ServiceIdentityHTTPOnlyReason)
	// ErrServiceIdentityMismatch refuses an attestation whose identity is not
	// service.<the bearer-authenticated service>.
	ErrServiceIdentityMismatch = errors.New("service_identity_mismatch")
)

func validServiceIdentityKeys(keys []string) error {
	if len(keys) < 1 || len(keys) > 8 {
		return errors.New("public_keys_required")
	}
	for _, key := range keys {
		if _, err := requestattestation.ParseServicePublicKey(key); err != nil {
			return ErrServiceIdentityKey
		}
	}
	return nil
}

// ServiceIdentityKeyIDs returns the key IDs of encoded public keys, in order.
func ServiceIdentityKeyIDs(keys []string) []string {
	ids := make([]string, 0, len(keys))
	for _, encoded := range keys {
		if key, err := requestattestation.ParseServicePublicKey(encoded); err == nil {
			ids = append(ids, requestattestation.ServiceKeyID(key))
		}
	}
	return ids
}

// SaveServiceIdentity registers (create) or edits a service identity for
// actorType "agent" (management) or "human" (operator console).
func (a *Authority) SaveServiceIdentity(ctx context.Context, input ServiceIdentityInput, create bool, actorType, actor string) (ServiceIdentitySave, error) {
	name, ok := requestattestation.ServiceIdentityName(input.ID)
	if !ok {
		return ServiceIdentitySave{}, ErrServiceIdentityID
	}
	// As for self-enrollment: only a registered, non-reserved service has an
	// identity, and an archived one cannot be brought back.
	if name == domain.ManagementServiceID || name == domain.AuthorityServiceID {
		return ServiceIdentitySave{}, store.ErrServiceNotEnrollable
	}
	backing, err := a.store.ServiceRegistration(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return ServiceIdentitySave{}, store.ErrServiceNotEnrollable
	} else if err != nil {
		return ServiceIdentitySave{}, err
	}
	enabled := true
	keys := input.PublicKeys
	if !create {
		if input.ExpectedETag == "" {
			return ServiceIdentitySave{}, errors.New("expected_etag_required")
		}
		current, err := a.store.ServiceIdentity(ctx, input.ID)
		if err != nil {
			return ServiceIdentitySave{}, err
		}
		enabled = current.Enabled
		if keys == nil {
			keys = current.PublicKeys
		}
	}
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if enabled && backing.ArchivedAt != nil {
		return ServiceIdentitySave{}, store.ErrServiceNotEnrollable
	}
	if err := validServiceIdentityKeys(keys); err != nil {
		return ServiceIdentitySave{}, err
	}
	outcome, err := a.store.SaveServiceIdentityAs(ctx, input.ID, enabled, keys, create, actorType, actor, input.ExpectedETag, a.now())
	if err != nil {
		return ServiceIdentitySave{}, err
	}
	if err := a.refreshServiceIdentities(ctx); err != nil {
		return ServiceIdentitySave{}, err
	}
	a.settleManagementDenials(ctx, outcome.Denied, actor)
	if outcome.RevokedGrants > 0 {
		a.kickRevocationNotifications(ctx)
	}
	saved, err := a.store.ServiceIdentity(ctx, input.ID)
	if err != nil {
		return ServiceIdentitySave{}, err
	}
	return ServiceIdentitySave{ServiceIdentity: saved, KeyIDs: ServiceIdentityKeyIDs(saved.PublicKeys), RevokedGrants: outcome.RevokedGrants, DeniedRequests: len(outcome.Denied.Requests), DeniedReleases: len(outcome.Denied.Releases)}, nil
}

// ServiceIdentity reads one service identity.
func (a *Authority) ServiceIdentity(ctx context.Context, id string) (store.ServiceIdentityRegistration, error) {
	return a.store.ServiceIdentity(ctx, id)
}

// ServiceIdentities lists every service identity.
func (a *Authority) ServiceIdentities(ctx context.Context) ([]store.ServiceIdentityRegistration, error) {
	return a.store.ServiceIdentities(ctx)
}

// DeleteServiceIdentity removes a disabled service identity with no live
// grants or pending requests.
func (a *Authority) DeleteServiceIdentity(ctx context.Context, id, expectedETag, actorType, actor string) error {
	if expectedETag == "" {
		return errors.New("expected_etag_required")
	}
	if err := a.store.DeleteServiceIdentityAs(ctx, id, actorType, actor, expectedETag, a.now()); err != nil {
		return err
	}
	return a.refreshServiceIdentities(ctx)
}

// ServiceIdentityEnrollment is what self-enrollment saved.
type ServiceIdentityEnrollment struct {
	ServiceIdentity store.ServiceIdentityRegistration `json:"service_identity"`
	KeyIDs          []string                          `json:"key_ids"`
	Created         bool                              `json:"created"`
	RevokedGrants   int                               `json:"revoked_grants"`
	DeniedRequests  int                               `json:"denied_requests"`
	DeniedReleases  int                               `json:"denied_releases"`
}

// EnrollServiceIdentity lets a registered resource service enroll itself as
// service.<id>, authenticated by its own Nebartva service token. The identity
// is enabled at once; it still holds nothing until an operator approves its
// standing requests. Enrolling a new key on an existing identity revokes its
// grants and denies its pending requests. Removing keys is an operator action:
// enrollment replaces the whole set, so a service can drop its own old key.
func (a *Authority) EnrollServiceIdentity(ctx context.Context, service domain.Service, keys []string) (ServiceIdentityEnrollment, error) {
	if service.ID == domain.ManagementServiceID || service.ID == domain.AuthorityServiceID || !requestattestation.ValidServiceName(service.ID) {
		return ServiceIdentityEnrollment{}, store.ErrServiceNotEnrollable
	}
	if err := validServiceIdentityKeys(keys); err != nil {
		return ServiceIdentityEnrollment{}, err
	}
	id := requestattestation.ServiceIdentityPrefix + service.ID
	saved, outcome, created, err := a.store.EnrollServiceIdentity(ctx, service.ID, id, keys, a.now())
	if err != nil {
		return ServiceIdentityEnrollment{}, err
	}
	if err := a.refreshServiceIdentities(ctx); err != nil {
		return ServiceIdentityEnrollment{}, err
	}
	a.settleManagementDenials(ctx, outcome.Denied, "service:"+service.ID)
	if outcome.RevokedGrants > 0 {
		a.kickRevocationNotifications(ctx)
	}
	return ServiceIdentityEnrollment{ServiceIdentity: saved, KeyIDs: ServiceIdentityKeyIDs(saved.PublicKeys), Created: created, RevokedGrants: outcome.RevokedGrants, DeniedRequests: len(outcome.Denied.Requests), DeniedReleases: len(outcome.Denied.Releases)}, nil
}

// AuthenticateServiceIdentity verifies a service identity attestation sent to
// the authority's own HTTP API (audience "nebartva") against the observed
// request, requires it to be service.<the bearer-authenticated service>, and
// claims its jti.
func (a *Authority) AuthenticateServiceIdentity(ctx context.Context, service domain.Service, attestation string, observed requestattestation.RequestBinding) (identity.Principal, error) {
	tokenType, err := requestattestation.TokenType(attestation)
	if err != nil || tokenType != requestattestation.ServiceAttestationType {
		return identity.Principal{}, errors.New("request_attestation_invalid")
	}
	verified, err := a.verifyBoundRequest(ctx, requestattestation.AuthorityServiceID, attestation, observed)
	if err != nil {
		return identity.Principal{}, err
	}
	if !verified.Service || verified.Principal.AgentID != requestattestation.ServiceIdentityPrefix+service.ID {
		return identity.Principal{}, ErrServiceIdentityMismatch
	}
	if _, err := a.claimAuthentication(ctx, requestattestation.AuthorityServiceID, verified, observed, false, false); err != nil {
		return identity.Principal{}, err
	}
	return identity.Principal{
		AgentID:            verified.Principal.AgentID,
		SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID),
		IssuedAt:           time.Unix(verified.Principal.IssuedAt, 0).UTC(),
	}, nil
}

// ServiceIdentityGrantInput is a service identity's grant request. There is
// no scope or duration: every service identity grant is standing and
// agent-scoped. The fields are accepted only with exactly those values.
type ServiceIdentityGrantInput struct {
	Purpose          string          `json:"purpose"`
	ServiceID        string          `json:"service"`
	Type             string          `json:"type"`
	Payload          json.RawMessage `json:"payload"`
	Scope            domain.Scope    `json:"scope,omitempty"`
	Standing         *bool           `json:"standing,omitempty"`
	TTLSeconds       *int64          `json:"ttl_seconds,omitempty"`
	RequestExpiresAt string          `json:"request_expires_at,omitempty"`
}

// RequestServiceIdentityGrant asks for a standing agent-scoped grant for a
// service identity. Its approval always goes to the operator console.
func (a *Authority) RequestServiceIdentityGrant(ctx context.Context, principal identity.Principal, input ServiceIdentityGrantInput) (RequestResult, error) {
	if !requestattestation.IsServiceIdentityID(principal.AgentID) {
		return RequestResult{}, ErrServiceIdentityMismatch
	}
	if (input.Scope != "" && input.Scope != domain.ScopeAgent) || (input.Standing != nil && !*input.Standing) || input.TTLSeconds != nil {
		return RequestResult{}, store.ErrServiceIdentityStandingOnly
	}
	standing := true
	grant := domain.GrantRequestInput{Purpose: input.Purpose, ServiceID: input.ServiceID, Type: input.Type, Payload: input.Payload, Scope: domain.ScopeAgent, Standing: &standing, RequestExpiresAt: input.RequestExpiresAt}
	if grant.ServiceID == "" {
		return RequestResult{}, errors.New("request_invalid")
	}
	console := domain.Channel{Adapter: requestattestation.OperatorAdapter, Target: requestattestation.OperatorTarget}
	return a.requestGrant(ctx, principal, console, grant, "agent", nil, store.OwnerService)
}

// ServiceIdentityRequestStatus reports one of the identity's own requests.
// Any other request is not found.
func (a *Authority) ServiceIdentityRequestStatus(ctx context.Context, principal identity.Principal, id string) (ServiceIdentityRequestState, error) {
	if id == "" || len(id) > 128 {
		return ServiceIdentityRequestState{}, ErrRequestNotFound
	}
	request, err := a.store.Request(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ServiceIdentityRequestState{}, ErrRequestNotFound
	}
	if err != nil {
		return ServiceIdentityRequestState{}, err
	}
	if request.OwnerKind != store.OwnerService || request.AgentID != principal.AgentID {
		return ServiceIdentityRequestState{}, ErrRequestNotFound
	}
	state := request.Status
	if state == "pending" && request.ExpiresAt != nil && !a.now().Before(*request.ExpiresAt) {
		state = "expired"
	}
	result := ServiceIdentityRequestState{RequestID: request.ID, State: state, ServiceID: request.ServiceID, Type: request.CanonicalType, RequestExpiresAt: request.ExpiresAt}
	if state == "approved" {
		if grant, err := a.store.GrantForRequest(ctx, request.ID, a.now()); err == nil {
			result.GrantID = grant.ID
			result.GrantActive = grant.Active
		}
	}
	return result, nil
}

// ServiceIdentityRequestState is a service identity's view of its request.
type ServiceIdentityRequestState struct {
	RequestID        string     `json:"request_id"`
	State            string     `json:"state"`
	ServiceID        string     `json:"service"`
	Type             string     `json:"type"`
	RequestExpiresAt *time.Time `json:"request_expires_at"`
	GrantID          string     `json:"grant_id,omitempty"`
	GrantActive      bool       `json:"grant_active,omitempty"`
}
