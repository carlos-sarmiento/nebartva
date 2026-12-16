package authority

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/canonicaljson"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/principal"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/serviceclient"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

type Authority struct {
	// effective is the startup configuration with the stored operator policy
	// applied. It is replaced whole when the operator changes the policy, so
	// every reader sees one consistent version.
	effective      atomic.Pointer[config.Config]
	policyMu       sync.Mutex
	store          *store.Store
	identity       *identity.Verifier
	validation     *serviceclient.Client
	channels       map[string]channel.Adapter
	now            func() time.Time
	notifyMu       sync.Mutex
	requestSigners atomic.Pointer[map[string]requestattestation.SignerRegistration]
	principals     principalRegistry
	services       serviceIdentities

	revocationMu      sync.Mutex
	revocationRunning bool
	revocationRerun   bool
	revocationPassMu  sync.Mutex
	revocationWorkers sync.WaitGroup
	// Guarded by revocationPassMu: services with a push worker running, and
	// services whose due rows were skipped while their worker ran.
	revocationInFlight map[string]bool
	revocationDeferred map[string]bool

	// Last successful approval feed read per reader since startup.
	readerReadsMu sync.Mutex
	readerReads   map[string]time.Time
}

type RequestResult struct {
	RequestID         string `json:"request_id,omitempty"`
	GrantID           string `json:"grant_id,omitempty"`
	State             string `json:"state"`
	NotificationState string `json:"notification_state,omitempty"`
}

type ReleaseResult struct {
	Released  bool   `json:"released"`
	Pending   bool   `json:"pending,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

// AuthorizeInput is the legacy /v1/authorize body. Scope is optional: omitted
// or "session" asks about the verified session; "agent" is the deprecated
// agent-only ask. ResponseDetail "coverage" opts into the coverage fields.
type AuthorizeInput struct {
	Scope          domain.Scope    `json:"scope,omitempty"`
	Type           string          `json:"type"`
	Payload        json.RawMessage `json:"payload"`
	CorrelationID  string          `json:"correlation_id,omitempty"`
	ResponseDetail string          `json:"response_detail,omitempty"`
}

// AgentScopeRejectedReason denies an explicit agent-scope ask once
// authorization.reject_agent_scope_checks is enabled.
const AgentScopeRejectedReason = "agent_scope_rejected"

func New(cfg *config.Config, persistent *store.Store, adapters ...channel.Adapter) *Authority {
	adapterMap := make(map[string]channel.Adapter, len(adapters))
	for _, adapter := range adapters {
		adapterMap[adapter.Name()] = adapter
	}
	// Bootstrap has validated the stored policy against the registry. Apply
	// it in place, so the caller's configuration and the authority start
	// from the same effective version; operator changes later install a new
	// copy.
	if persistent != nil {
		if policy, _, found, err := persistent.Policy(context.Background()); err == nil && found {
			if applied, err := cfg.ApplyPolicy(policy); err == nil {
				*cfg = *applied
			}
		}
	}
	principals := principalRegistry{agents: persistent, issuers: &atomic.Pointer[principal.Issuers]{}}
	authority := &Authority{
		store:      persistent,
		identity:   &identity.Verifier{Registry: principals, FingerprintKey: cfg.FingerprintKey(), MaxAge: cfg.TokenMaxAge(), FutureSkew: cfg.FutureClockSkew()},
		validation: serviceclient.New(cfg), channels: adapterMap, now: func() time.Time { return time.Now().UTC() },
		principals:         principals,
		revocationInFlight: map[string]bool{}, revocationDeferred: map[string]bool{},
	}
	authority.install(cfg)
	// A store that cannot list service identities leaves none verifiable;
	// the next successful change reloads them.
	_ = authority.refreshServiceIdentities(context.Background())
	authority.validation.ResolveMaterial = authority.serviceMaterial
	return authority
}

// cfg returns the effective configuration.
func (a *Authority) cfg() *config.Config { return a.effective.Load() }

// install makes cfg the effective configuration and pushes its policy into
// the parts that hold their own copies: request signers, principal issuers,
// service callback limits, Ikat approvers and the audit exclusion set.
func (a *Authority) install(cfg *config.Config) {
	signers := map[string]requestattestation.SignerRegistration{}
	if cfg.RequestAttestation != nil {
		for _, signer := range cfg.RequestAttestation.Signers {
			registration := requestattestation.SignerRegistration{Enabled: signer.Enabled, AllowRelay: signer.AllowRelay, Keys: map[string]crypto.PublicKey{}, AllowedAgents: stringSet(signer.AllowedAgents), AllowedRuntimes: stringSet(signer.AllowedRuntimes)}
			for _, encoded := range signer.PublicKeys {
				// Startup validation already refused any key Parse rejects.
				if key, err := signingkey.Parse(encoded); err == nil {
					registration.Keys[requestattestation.KeyID(key)] = key
				}
			}
			signers[signer.ID] = registration
		}
	}
	issuers := newPrincipalIssuers(cfg)
	a.validation.SetLimits(cfg)
	if cfg.Channels.Ikat != nil {
		for _, adapter := range a.channels {
			if approvers, ok := adapter.(interface{ SetApprovers([]string) }); ok {
				approvers.SetApprovers(cfg.Channels.Ikat.ApproverUserIDs)
			}
		}
	}
	if a.store != nil {
		a.store.SetExcludedEventServices(cfg.Audit.ExcludedEventServices)
	}
	a.requestSigners.Store(&signers)
	a.principals.issuers.Store(&issuers)
	a.effective.Store(cfg)
}

func stringSet(values []string) map[string]bool {
	result := make(map[string]bool, len(values))
	for _, value := range values {
		result[value] = true
	}
	return result
}

func (a *Authority) LookupRequestSigner(signerID string) (requestattestation.SignerRegistration, bool) {
	registration, ok := (*a.requestSigners.Load())[signerID]
	return registration, ok
}

func (a *Authority) VerifyAgent(token string) (identity.Principal, error) {
	return a.identity.Verify(token)
}

func (a *Authority) VerifyApprovalSession(token string) (identity.Principal, domain.Channel, error) {
	claims, _, err := requestattestation.VerifyApprovalProof(token, a.principals, a.now(), a.cfg().AttestationFutureClockSkew())
	if err != nil {
		return identity.Principal{}, domain.Channel{}, identity.ErrInvalid
	}
	if claims.ApprovalChannel == nil {
		return identity.Principal{}, domain.Channel{}, errors.New("approval_channel_required")
	}
	return identity.Principal{
		AgentID:            claims.AgentID,
		SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), claims.SessionID),
		IssuedAt:           time.Unix(claims.IssuedAt, 0).UTC(),
	}, *claims.ApprovalChannel, nil
}

func (a *Authority) AuthenticateService(ctx context.Context, token string) (domain.Service, error) {
	service, err := a.store.AuthenticateService(ctx, token)
	if err == nil && service.ID == domain.AuthorityServiceID {
		// A row registered before the ID was reserved must never present
		// attestations addressed to the authority itself.
		return domain.Service{}, store.ErrNotFound
	}
	return service, err
}

func (a *Authority) ListAgentServices(ctx context.Context) ([]store.AgentService, error) {
	return a.store.ListAgentServices(ctx)
}

// AgentList returns every registered agent, disabled ones included, ordered by
// ID, for GET /v1/agents. The caller checks the service's list_agents
// permission first; the agent IDs themselves are not secret from a service the
// operator granted that permission.
func (a *Authority) AgentList(ctx context.Context) ([]store.AgentListEntry, error) {
	return a.store.AgentList(ctx)
}

func (a *Authority) RequestGrant(ctx context.Context, principal identity.Principal, approvalChannel domain.Channel, input domain.GrantRequestInput, origin string, authenticatedService *domain.Service) (RequestResult, error) {
	if requestattestation.IsServiceIdentityID(principal.AgentID) {
		// Service identities request grants only through RequestServiceIdentityGrant.
		return RequestResult{}, ErrServiceIdentityHTTPOnly
	}
	return a.requestGrant(ctx, principal, approvalChannel, input, origin, authenticatedService, store.OwnerAgent)
}

func (a *Authority) requestGrant(ctx context.Context, principal identity.Principal, approvalChannel domain.Channel, input domain.GrantRequestInput, origin string, authenticatedService *domain.Service, ownerKind string) (RequestResult, error) {
	if origin != "agent" && origin != "service" {
		return RequestResult{}, errors.New("request_origin_invalid")
	}
	if len(input.Purpose) == 0 || len(input.Purpose) > a.cfg().Requests.MaximumPurposeBytes || len(input.Type) == 0 || len(input.Type) > 128 {
		return RequestResult{}, errors.New("request_invalid")
	}
	if approvalChannel.Adapter == "" || len(approvalChannel.Adapter) > 32 || approvalChannel.Target == "" || len(approvalChannel.Target) > 256 {
		return RequestResult{}, errors.New("approval_channel_required")
	}
	adapter, ok := a.channels[approvalChannel.Adapter]
	if !ok {
		return RequestResult{}, errors.New("approval_channel_required")
	}
	// An adapter with a fixed set of targets (webhooks) refuses an unknown
	// one now, instead of leaving a request that can never be delivered.
	if targets, fixed := adapter.(channel.TargetChecker); fixed && !targets.HasTarget(approvalChannel.Target) {
		return RequestResult{}, errors.New("approval_channel_required")
	}
	requested, err := input.RequestedOption()
	if err != nil {
		return RequestResult{}, err
	}
	deadline, err := a.requestDeadline(input.RequestExpiresAt, a.now())
	if err != nil {
		return RequestResult{}, err
	}
	rawPayload, err := canonicaljson.Canonicalize(input.Payload, a.cfg().Requests.MaximumPayloadBytes, a.cfg().Requests.MaximumPayloadDepth)
	if err != nil {
		return RequestResult{}, err
	}
	var service domain.Service
	if authenticatedService != nil {
		service = *authenticatedService
		if input.ServiceID != "" && input.ServiceID != service.ID {
			return RequestResult{}, errors.New("service_identity_mismatch")
		}
		input.ServiceID = service.ID
	} else {
		service, err = a.store.Service(ctx, input.ServiceID)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrNotFound):
				return RequestResult{}, errors.New("service_not_registered")
			case errors.Is(err, store.ErrServiceDisabled):
				return RequestResult{}, errors.New("service_unavailable")
			default:
				return RequestResult{}, errors.New("authority_unavailable")
			}
		}
	}
	validation, _, err := a.validation.Validate(ctx, service, domain.ValidationRequest{
		AgentID: principal.AgentID, SessionFingerprint: principal.SessionFingerprint, Type: input.Type, Payload: rawPayload, Requested: requested,
	})
	callbackCategory := ""
	if err != nil {
		callbackCategory = err.Error()
	}
	callbackHealthy := err == nil || errors.Is(err, serviceclient.ErrRejected)
	_ = a.store.RecordCallbackResult(ctx, service.ID, principal.AgentID, callbackCategory, callbackHealthy, a.now())
	if err != nil {
		if errors.Is(err, serviceclient.ErrUnavailable) || errors.Is(err, serviceclient.ErrInvalid) {
			return RequestResult{}, errors.New("service_unavailable")
		}
		return RequestResult{}, err
	}
	canonicalPayload, err := canonicaljson.Canonicalize(validation.CanonicalPayload, a.cfg().Requests.MaximumPayloadBytes, a.cfg().Requests.MaximumPayloadDepth)
	if err != nil {
		return RequestResult{}, errors.New("validation_invalid")
	}
	if existing, err := a.store.ExistingGrant(ctx, service, principal, requested, validation.CanonicalType, canonicalPayload, a.now()); err != nil {
		return RequestResult{}, err
	} else if existing != nil {
		return RequestResult{GrantID: existing.ID, State: "already_granted"}, nil
	}
	nonce, err := randomNonce()
	if err != nil {
		return RequestResult{}, err
	}
	createNow := a.now()
	var expiresAt *time.Time
	if deadline != nil {
		if !deadline.After(createNow) {
			return RequestResult{}, ErrRequestDeadlineInvalid
		}
		expiresAt = deadline
	}
	request, duplicate, err := a.store.CreateRequest(ctx, store.CreateRequestParams{
		Principal: principal, Service: service, Origin: origin, Channel: approvalChannel, Input: input, RawPayload: rawPayload, Requested: requested,
		CanonicalPayload: canonicalPayload, Validation: validation, DecisionNonce: nonce, Now: createNow, ExpiresAt: expiresAt, LifetimeSeconds: a.cfg().RequestLifetimeSeconds(),
		IssuedPrincipal: ownerKind == store.OwnerAgent && a.principals.isIssuedPrincipal(principal.AgentID), OwnerKind: ownerKind,
	})
	if err != nil {
		return RequestResult{}, err
	}
	if duplicate && request.NotificationState == "delivered" {
		return RequestResult{RequestID: request.ID, State: "pending", NotificationState: request.NotificationState}, nil
	}
	state, err := a.deliverRequest(ctx, adapter, request, nonce, duplicate)
	if err != nil {
		return RequestResult{}, err
	}
	return RequestResult{RequestID: request.ID, State: "pending", NotificationState: state}, nil
}

// requestDeadline resolves the caller's optional request_expires_at into the
// effective pending-request deadline. The caller may only shorten the
// configured pending window (Requests.Lifetime), never extend it. An
// omitted value leaves the configured default in place; a value that is not a
// valid RFC3339 timestamp or that has already elapsed by now is rejected. The
// configured bound is computed in integer seconds and clamped with the same
// saturation the store applies, so a large configured lifetime cannot overflow
// a time.Duration and drag a valid caller deadline into the past.
func (a *Authority) requestDeadline(requested string, now time.Time) (*time.Time, error) {
	if requested == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, requested)
	if err != nil {
		return nil, ErrRequestDeadlineInvalid
	}
	deadline := parsed.UTC()
	// The caller may only shorten the configured pending window, never extend
	// it, and an instant that is not strictly in the future is rejected before
	// any rounding so a past or equal fractional value can never be accepted.
	if !deadline.After(now) {
		return nil, ErrRequestDeadlineInvalid
	}
	// Persist in whole seconds, floored conservatively, and re-check that the
	// floored value is still strictly in the future so the grant can never run
	// past the caller's exact bound.
	deadline = deadline.Truncate(time.Second)
	if !deadline.After(now) {
		return nil, ErrRequestDeadlineInvalid
	}
	if lifetime := a.cfg().RequestLifetimeSeconds(); lifetime > 0 {
		// Integer-second configured bound, floored to the current whole second
		// exactly as store.CreateRequest does, so both paths agree on the
		// effective deadline. Comparing in seconds means a large configured
		// lifetime can never overflow a time.Duration.
		nowUnix := now.Truncate(time.Second).Unix()
		// Saturation matching store.CreateRequest: a configured window whose
		// second-sum would overflow int64 saturates to the store maximum
		// instead of wrapping negative. Guard as nowUnix > MaxInt64-lifetime so
		// the subtraction never overflows even for a pre-epoch Now (lifetime is
		// non-negative here).
		var configuredUnix int64
		if nowUnix > math.MaxInt64-lifetime {
			configuredUnix = math.MaxInt64
		} else {
			configuredUnix = nowUnix + lifetime
		}
		if deadline.Unix() > configuredUnix {
			deadline = time.Unix(configuredUnix, 0).UTC()
		}
	}
	return &deadline, nil
}

func (a *Authority) deliverRequest(ctx context.Context, adapter channel.Adapter, request domain.Request, nonce string, rotateNonce bool) (string, error) {
	a.notifyMu.Lock()
	defer a.notifyMu.Unlock()
	latest, err := a.store.Request(ctx, request.ID)
	if err != nil {
		return "failed", err
	}
	if latest.Status != "pending" || latest.NotificationState == "delivered" {
		return latest.NotificationState, nil
	}
	if rotateNonce {
		nonce, err = randomNonce()
		if err != nil {
			return "failed", err
		}
		if err := a.store.SetDecisionNonce(ctx, latest.ID, nonce); err != nil {
			return "failed", err
		}
	}
	messageReference, publishErr := adapter.Publish(ctx, latest, nonce)
	if publishErr != nil {
		_ = a.store.MarkNotification(ctx, latest.ID, "failed", "", a.now())
		return "failed", nil
	}
	if err := a.store.MarkNotification(ctx, latest.ID, "delivered", messageReference, a.now()); err != nil {
		return "failed", err
	}
	return "delivered", nil
}

func (a *Authority) Authorize(ctx context.Context, service domain.Service, principal identity.Principal, input AuthorizeInput) (domain.AuthorizationResult, error) {
	coverage := input.ResponseDetail == domain.ResponseDetailCoverage
	deny := func(scope domain.Scope, reason string) (domain.AuthorizationResult, error) {
		_ = a.store.RecordAuthorizationFailure(ctx, service.ID, principal.AgentID, scope, reason, input.CorrelationID, a.now())
		return domain.AuthorizationResult{Allowed: false, Reason: reason}.WithDetail(coverage), nil
	}
	scope := input.Scope
	if scope == "" {
		scope = domain.ScopeSession
	}
	if scope != domain.ScopeAgent && scope != domain.ScopeSession {
		return deny(input.Scope, "scope_invalid")
	}
	if !domain.ValidResponseDetail(input.ResponseDetail) {
		return deny(scope, "payload_invalid")
	}
	if scope == domain.ScopeAgent && a.cfg().Authorization.RejectAgentScopeChecks {
		return deny(scope, AgentScopeRejectedReason)
	}
	if input.Type == "" || len(input.Type) > 128 {
		return deny(scope, "payload_invalid")
	}
	payload, err := canonicaljson.Canonicalize(input.Payload, a.cfg().Requests.MaximumPayloadBytes, a.cfg().Requests.MaximumPayloadDepth)
	if err != nil {
		return deny(scope, "payload_invalid")
	}
	result, err := a.store.Authorize(ctx, service, principal, scope, input.Type, payload, input.CorrelationID, a.now())
	if err != nil {
		return domain.AuthorizationResult{}, err
	}
	return result.WithDetail(coverage), nil
}

// sessionIDRefusal refuses include_session_id before verification, from the
// request and the registration alone: without include_principal, or from a
// service whose registration does not set expose_session_id. A service
// identity is not refused here; it is verified first and then refused by
// serviceIdentitySessionRefusal, so an unverified caller never learns that a
// token type is a service identity.
func sessionIDRefusal(service domain.Service, includePrincipal, includeSessionID bool) *RequestRefusal {
	switch {
	case !includeSessionID:
		return nil
	case !includePrincipal:
		return &RequestRefusal{Reason: requestattestation.SessionIDRequiresPrincipalReason}
	case !service.ExposeSessionID:
		return &RequestRefusal{Reason: requestattestation.SessionIDNotPermittedReason}
	}
	return nil
}

// serviceIdentitySessionRefusal is the refusal of include_session_id for a
// verified service identity, whose session ID is the synthetic
// "service:<service_id>" and is never disclosed. It runs only after
// verification succeeds, for a token that verified as a service attestation,
// and always before the replay claim, so the attestation stays unconsumed.
func serviceIdentitySessionRefusal(verified requestattestation.VerifiedRequest, includeSessionID bool) *RequestRefusal {
	if !includeSessionID || !verified.Service {
		return nil
	}
	return &RequestRefusal{Reason: requestattestation.ServiceIdentityHTTPOnlyReason}
}

// unverifiedServiceSessionRefusal is what an attestation that only claims the
// service type in its unverified header gets when it fails to verify: exactly
// the refusal this endpoint gave before service identities were verified
// first. Keeping it means a forged service attestation learns nothing new
// from the verification that decides the real answer, and nothing about the
// caller's registration that the caller did not already know. It is reached
// only where sessionIDRefusal did not already refuse, so the registration
// permits the opt-in and include_principal was set.
func unverifiedServiceSessionRefusal(service domain.Service, attestation string, includePrincipal, includeSessionID bool) *RequestRefusal {
	if !includeSessionID || !includePrincipal || !service.ExposeSessionID {
		return nil
	}
	tokenType, err := requestattestation.TokenType(attestation)
	if err != nil || tokenType != requestattestation.ServiceAttestationType {
		return nil
	}
	return &RequestRefusal{Reason: requestattestation.SessionIDNotPermittedReason}
}

// IsRelay reports whether serviceID is an enabled request signer with
// allow_relay: the only services that may receive the principal on denials.
func (a *Authority) IsRelay(serviceID string) bool {
	if a.cfg().RequestAttestation == nil {
		return false
	}
	for _, signer := range a.cfg().RequestAttestation.Signers {
		if signer.ID == serviceID && signer.Enabled && signer.AllowRelay {
			return true
		}
	}
	return false
}

// principalOnDenialRefusal refuses include_principal_on_denial without
// include_principal, or from a service that is not a relay whose registration
// sets expose_principal_on_denial.
func (a *Authority) principalOnDenialRefusal(service domain.Service, input requestattestation.AuthorizationRequest) *RequestRefusal {
	switch {
	case !input.IncludePrincipalOnDenial:
		return nil
	case !input.IncludePrincipal:
		return &RequestRefusal{Reason: requestattestation.PrincipalOnDenialRequiresPrincipalReason}
	case !service.ExposePrincipalOnDenial || !a.IsRelay(service.ID):
		return &RequestRefusal{Reason: requestattestation.PrincipalOnDenialNotPermittedReason}
	}
	return nil
}

// AuthorizeAttested returns a *RequestRefusal error, answered with HTTP 400,
// for an include_session_id or include_principal_on_denial the service may
// not have.
func (a *Authority) AuthorizeAttested(ctx context.Context, service domain.Service, input requestattestation.AuthorizationRequest) (requestattestation.AuthorizationResponse, error) {
	refusal := sessionIDRefusal(service, input.IncludePrincipal, input.IncludeSessionID)
	if refusal == nil {
		refusal = a.principalOnDenialRefusal(service, input)
	}
	if refusal != nil {
		a.RecordAuthorizationFailure(ctx, service, nil, input.Capability.EffectiveScope(), refusal.Reason, input.Operation.CorrelationID)
		return requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: refusal.Reason}, refusal
	}
	if a.cfg().RequestAttestation == nil || input.Version != requestattestation.AuthorizationVersion || requestattestation.ValidateBinding(input.Observed) != nil || requestattestation.ValidateCapability(input.Capability) != nil || !domain.ValidResponseDetail(input.ResponseDetail) || len(input.Attestation) > requestattestation.MaximumRelayedCompactBytes || len(input.Operation.CorrelationID) > 128 || len(input.Operation.OperationID) > 256 || len(input.Operation.ExpectedRev) > 256 {
		a.RecordAuthorizationFailure(ctx, service, nil, input.Capability.Scope, "request_attestation_invalid", input.Operation.CorrelationID)
		return requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "request_attestation_invalid"}, nil
	}
	coverage := input.ResponseDetail == domain.ResponseDetailCoverage
	deny := func(reason string) requestattestation.AuthorizationResponse {
		return attestedResponse(domain.AuthorizationResult{Allowed: false, Reason: reason}, "", false, coverage)
	}
	// An omitted scope is a session ask. Matching, auditing, and the replay
	// fingerprint all use this effective scope.
	scope := input.Capability.EffectiveScope()
	verified, err := a.verifyBoundRequest(ctx, service.ID, input.Attestation, input.Observed)
	if err != nil {
		if refusal := unverifiedServiceSessionRefusal(service, input.Attestation, input.IncludePrincipal, input.IncludeSessionID); refusal != nil {
			a.RecordAuthorizationFailure(ctx, service, nil, scope, refusal.Reason, input.Operation.CorrelationID)
			return requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: refusal.Reason}, refusal
		}
		var principal *identity.Principal
		if verified.Principal.AgentID != "" {
			principal = &identity.Principal{AgentID: verified.Principal.AgentID, SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID)}
		}
		a.RecordAuthorizationFailure(ctx, service, principal, scope, err.Error(), input.Operation.CorrelationID)
		return deny(err.Error()), nil
	}
	// A verified service identity may not have the raw session ID. Refused
	// here, before the replay claim, so the attestation is not consumed.
	if refusal := serviceIdentitySessionRefusal(verified, input.IncludeSessionID); refusal != nil {
		a.RecordAuthorizationFailure(ctx, service, &identity.Principal{AgentID: verified.Principal.AgentID, SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID)}, scope, refusal.Reason, input.Operation.CorrelationID)
		return requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: refusal.Reason}, refusal
	}
	principal := identity.Principal{AgentID: verified.Principal.AgentID, SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID), IssuedAt: time.Unix(verified.Principal.IssuedAt, 0).UTC()}
	// A denial after verification carries the principal only on the
	// permitted opt-in.
	verifiedDeny := func(reason string) requestattestation.AuthorizationResponse {
		response := deny(reason)
		if input.IncludePrincipalOnDenial {
			response.Principal = verifiedPrincipal(principal, verified, input.IncludeSessionID)
		}
		return response
	}
	if scope == domain.ScopeAgent && a.cfg().Authorization.RejectAgentScopeChecks {
		// Rejected before the replay claim, so the attestation is not consumed.
		rejected := identity.Principal{AgentID: verified.Principal.AgentID}
		a.RecordAuthorizationFailure(ctx, service, &rejected, scope, AgentScopeRejectedReason, input.Operation.CorrelationID)
		return verifiedDeny(AgentScopeRejectedReason), nil
	}
	payload, err := canonicaljson.Canonicalize(input.Capability.Payload, a.cfg().Requests.MaximumPayloadBytes, a.cfg().Requests.MaximumPayloadDepth)
	if err != nil {
		return verifiedDeny("payload_invalid"), nil
	}
	fingerprint, err := a.attestedFingerprint(service.ID, principal, verified, input, payload)
	if err != nil {
		return requestattestation.AuthorizationResponse{}, err
	}
	result, err := a.store.AuthorizeAttested(ctx, service, principal, verified.ReplaySignerID(), verified.JTI(), fingerprint, scope, store.MatchOptions{FieldSubset: input.Capability.AllowFieldSubset, TargetSubset: input.Capability.AllowTargetSubset}, input.Capability.Type, payload, input.Operation.CorrelationID, time.Unix(verified.ExpiresAt(), 0).UTC(), a.now())
	if err != nil {
		return requestattestation.AuthorizationResponse{}, err
	}
	response := attestedResponse(result.Authorization, verified.JTI(), result.Retry, coverage)
	if (input.IncludePrincipal && response.Allowed) || (input.IncludePrincipalOnDenial && !response.Allowed) {
		response.Principal = verifiedPrincipal(principal, verified, input.IncludeSessionID)
	}
	if input.IncludeRequestChannel && response.Allowed {
		response.RequestChannel = requestattestation.SessionChannel(verified.Principal.SessionID)
	}
	return response, nil
}

// verifiedPrincipal is the opt-in identity of an allowed or authenticated
// request: the inbound principal for a relayed attestation. includeSessionID
// adds the raw session ID the fingerprint is derived from; callers have
// already checked that the service may have it.
func verifiedPrincipal(principal identity.Principal, verified requestattestation.VerifiedRequest, includeSessionID bool) *requestattestation.VerifiedPrincipal {
	result := &requestattestation.VerifiedPrincipal{AgentID: principal.AgentID, RuntimeID: verified.Principal.RuntimeID, SessionFingerprint: principal.SessionFingerprint}
	if verified.Relay != nil {
		result.RelayID = verified.Relay.Claims.RelayID
	}
	// A service identity's fixed session ID is never exposed.
	if includeSessionID && !verified.Service {
		result.SessionID = verified.Principal.SessionID
	}
	return result
}

// attestedResponse renders a decision in the request-authorization shape. The
// coverage fields appear only when the request opted in.
func attestedResponse(result domain.AuthorizationResult, correlationID string, retry, coverage bool) requestattestation.AuthorizationResponse {
	result = result.WithDetail(coverage)
	response := requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: result.Allowed, GrantID: result.GrantID, Scope: result.Scope, Reason: result.Reason, CorrelationID: correlationID, Retry: retry, CoveredBy: result.CoveredBy, Standing: result.Standing, Overridden: result.Overridden}
	if result.ExpiresAt != nil {
		value := result.ExpiresAt.Unix()
		response.ExpiresAt = &value
	}
	return response
}

func (a *Authority) attestedFingerprint(serviceID string, principal identity.Principal, verified requestattestation.VerifiedRequest, input requestattestation.AuthorizationRequest, canonicalPayload []byte) (string, error) {
	binding, err := requestattestation.CanonicalBinding(input.Observed)
	if err != nil {
		return "", err
	}
	relay, err := relayFingerprint(verified)
	if err != nil {
		return "", err
	}
	// The decision depends on the effective scope, not its spelling, so an
	// omitted scope is fingerprinted as "session" and an exact retry of the
	// same request always maps to the same snapshot. allow_agent_fallback no
	// longer changes any decision (session asks always fall back to agent
	// grants and agent asks reject it), so it is fingerprinted as false.
	encoded, err := json.Marshal(struct {
		ServiceID             string                               `json:"service_id"`
		AgentID               string                               `json:"agent_id"`
		SessionFingerprint    string                               `json:"session_fingerprint"`
		RuntimeID             string                               `json:"runtime_id"`
		SignerID              string                               `json:"signer_id"`
		SignerKeyID           string                               `json:"signer_key_id"`
		Binding               json.RawMessage                      `json:"binding"`
		CapabilityType        string                               `json:"capability_type"`
		CapabilityPayload     json.RawMessage                      `json:"capability_payload"`
		Scope                 domain.Scope                         `json:"scope"`
		AllowAgentFallback    bool                                 `json:"allow_agent_fallback"`
		AllowFieldSubset      bool                                 `json:"allow_field_subset"`
		AllowTargetSubset     bool                                 `json:"allow_target_subset,omitempty"`
		Operation             requestattestation.OperationMetadata `json:"operation"`
		ResponseDetail        string                               `json:"response_detail,omitempty"`
		Relay                 *relayReplayFields                   `json:"relay,omitempty"`
		IncludePrincipal      bool                                 `json:"include_principal,omitempty"`
		IncludeRequestChannel bool                                 `json:"include_request_channel,omitempty"`
		IncludeSessionID      bool                                 `json:"include_session_id,omitempty"`
		IncludeOnDenial       bool                                 `json:"include_principal_on_denial,omitempty"`
	}{serviceID, principal.AgentID, principal.SessionFingerprint, verified.Principal.RuntimeID, verified.Claims.SignerID, verified.KeyID, binding, input.Capability.Type, canonicalPayload, input.Capability.EffectiveScope(), false, input.Capability.AllowFieldSubset, input.Capability.AllowTargetSubset, input.Operation, input.ResponseDetail, relay, input.IncludePrincipal, input.IncludeRequestChannel, input.IncludeSessionID, input.IncludePrincipalOnDenial})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, a.cfg().ReplayFingerprintKey())
	_, _ = mac.Write(encoded)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// relayReplayFields extend a replay fingerprint for a relayed attestation.
// Direct attestations omit them, so their fingerprints are unchanged.
type relayReplayFields struct {
	RelayID         string          `json:"relay_id"`
	RelayKeyID      string          `json:"relay_key_id"`
	InboundSignerID string          `json:"inbound_signer_id"`
	InboundJTI      string          `json:"inbound_jti"`
	InboundBinding  json.RawMessage `json:"inbound_binding"`
}

func relayFingerprint(verified requestattestation.VerifiedRequest) (*relayReplayFields, error) {
	if verified.Relay == nil {
		return nil, nil
	}
	inbound, err := requestattestation.CanonicalBinding(verified.Claims.Request)
	if err != nil {
		return nil, err
	}
	return &relayReplayFields{RelayID: verified.Relay.Claims.RelayID, RelayKeyID: verified.Relay.KeyID, InboundSignerID: verified.Claims.SignerID, InboundJTI: verified.Claims.JTI, InboundBinding: inbound}, nil
}

func (a *Authority) RecordAuthorizationFailure(ctx context.Context, service domain.Service, principal *identity.Principal, scope domain.Scope, reason, correlationID string) {
	agentID := ""
	if principal != nil {
		agentID = principal.AgentID
	}
	_ = a.store.RecordAuthorizationFailure(ctx, service.ID, agentID, scope, reason, correlationID, a.now())
}

func (a *Authority) HandleInteraction(ctx context.Context, adapterName string, body []byte) error {
	adapter, ok := a.channels[adapterName]
	if !ok {
		return channel.ErrInteraction
	}
	interaction, err := adapter.ParseInteraction(body)
	if err != nil {
		return err
	}
	request, err := a.store.Request(ctx, interaction.RequestID)
	if err != nil {
		release, releaseErr := a.store.GrantReleaseRequest(ctx, interaction.RequestID)
		if releaseErr != nil {
			return err
		}
		if release.Channel.Adapter != adapterName || release.Channel.Target != interaction.ChannelTarget || release.MessageReference != interaction.MessageReference {
			return channel.ErrInteraction
		}
		if err := a.store.DecideGrantReleaseChannel(ctx, release.ID, interaction.Nonce, interaction.ActorID, interaction.Approve, a.now()); err != nil {
			return err
		}
		state := "denied"
		if interaction.Approve {
			state = "approved"
			a.kickRevocationNotifications(ctx)
		}
		release.Status = state
		return adapter.SettleRelease(ctx, release, state, interaction.ActorID)
	}
	if request.Channel.Adapter != adapterName || request.Channel.Target != interaction.ChannelTarget || request.MessageReference != interaction.MessageReference {
		return channel.ErrInteraction
	}
	selected, ok := serviceclient.Offered(request.Validation, interaction.OptionIndex)
	if !ok {
		return channel.ErrInteraction
	}
	request, _, err = a.store.Decide(ctx, request.ID, interaction.Nonce, interaction.ActorID, selected, interaction.Approve, a.now())
	if err != nil {
		if errors.Is(err, store.ErrRequestSettled) || errors.Is(err, store.ErrRequestExpired) {
			latest, getErr := a.store.Request(ctx, request.ID)
			if getErr == nil {
				_ = adapter.Settle(ctx, latest, latest.Status, interaction.ActorID)
			}
		}
		return err
	}
	return adapter.Settle(ctx, request, request.Status, interaction.ActorID)
}

func (a *Authority) OperatorSnapshot(ctx context.Context) (store.OperatorSnapshot, error) {
	snapshot, err := a.store.OperatorSnapshot(ctx, a.now())
	if err != nil {
		return snapshot, err
	}
	snapshot.PrincipalIssuers = make([]map[string]any, 0, len(a.principals.list()))
	for _, issuer := range a.principals.list() {
		snapshot.PrincipalIssuers = append(snapshot.PrincipalIssuers, map[string]any{"id": issuer.ID, "enabled": issuer.Enabled, "agent_id_prefix": issuer.Prefix, "runtime_id": issuer.RuntimeID, "active_key_count": len(issuer.Keys)})
	}
	// Principals whose issuer is no longer configured are left out; their
	// rows never verify anything.
	principals := snapshot.IssuerPrincipals[:0]
	for _, row := range snapshot.IssuerPrincipals {
		id, _ := row["id"].(string)
		if issuer, matched, _ := a.principals.list().Match(id); matched {
			row["issuer_id"] = issuer.ID
			principals = append(principals, row)
		}
	}
	snapshot.IssuerPrincipals = principals
	for _, request := range snapshot.PendingRequests {
		id, _ := request["id"].(string)
		nonce, err := randomNonce()
		if err != nil {
			return snapshot, err
		}
		if err := a.store.IssueOperatorNonce(ctx, id, nonce); err != nil {
			return snapshot, err
		}
		request["decision_nonce"] = nonce
	}
	for _, request := range snapshot.PendingReleases {
		id, _ := request["id"].(string)
		nonce, err := randomNonce()
		if err != nil {
			return snapshot, err
		}
		if err := a.store.IssueReleaseOperatorNonce(ctx, id, nonce); err != nil {
			return snapshot, err
		}
		request["decision_nonce"] = nonce
	}
	return snapshot, nil
}

func (a *Authority) OperatorDecide(ctx context.Context, requestID, nonce, actor string, optionIndex int, approve, standingOverride bool) error {
	request, err := a.store.Request(ctx, requestID)
	if err != nil {
		return err
	}
	selected := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	if !standingOverride {
		var ok bool
		selected, ok = serviceclient.Offered(request.Validation, optionIndex)
		if !ok {
			return errors.New("approval_option_invalid")
		}
	}
	request, _, err = a.store.DecideOperator(ctx, requestID, nonce, actor, selected, approve, standingOverride, a.now())
	if err != nil {
		return err
	}
	if adapter := a.channels[request.Channel.Adapter]; adapter != nil {
		// The channel shows the operator's display name beside the stable
		// principal; the stored decision keeps only the principal.
		_ = adapter.Settle(ctx, request, request.Status, store.ActorLabel(ctx, actor))
	}
	return nil
}

func (a *Authority) Revoke(ctx context.Context, grantID, actorType, actorID, reason string) error {
	if err := a.store.RevokeGrant(ctx, grantID, actorType, actorID, reason, a.now()); err != nil {
		return err
	}
	a.kickRevocationNotifications(ctx)
	return nil
}

func (a *Authority) Release(ctx context.Context, grantID string, principal identity.Principal) (ReleaseResult, error) {
	released, requestID, err := a.store.ReleaseGrant(ctx, grantID, principal, a.now())
	if err == nil && released {
		a.kickRevocationNotifications(ctx)
	}
	return ReleaseResult{Released: released, Pending: !released && requestID != "", RequestID: requestID}, err
}

func (a *Authority) ReleaseForService(ctx context.Context, grantID string, service domain.Service, principal identity.Principal) (ReleaseResult, error) {
	if grantID == "" || len(grantID) > 128 {
		return ReleaseResult{}, ErrGrantNotFound
	}
	released, requestID, err := a.store.ReleaseServiceGrant(ctx, grantID, service.ID, principal, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return ReleaseResult{}, ErrGrantNotFound
	}
	if err == nil && released {
		a.kickRevocationNotifications(ctx)
	}
	return ReleaseResult{Released: released, Pending: !released && requestID != "", RequestID: requestID}, err
}

func (a *Authority) OperatorDecideRelease(ctx context.Context, requestID, nonce, actor string, approve bool) error {
	request, err := a.store.GrantReleaseRequest(ctx, requestID)
	if err != nil {
		return err
	}
	if err := a.store.DecideGrantRelease(ctx, requestID, nonce, actor, approve, a.now()); err != nil {
		return err
	}
	state := "denied"
	if approve {
		state = "approved"
		a.kickRevocationNotifications(ctx)
	}
	if adapter := a.channels[request.Channel.Adapter]; adapter != nil && request.MessageReference != "" {
		_ = adapter.SettleRelease(ctx, request, state, store.ActorLabel(ctx, actor))
	}
	return nil
}

func (a *Authority) GrantStatus(ctx context.Context, principal identity.Principal) ([]domain.Grant, error) {
	return a.store.ActiveGrantsForAgent(ctx, principal, a.now())
}

func (a *Authority) Healthy(ctx context.Context) bool {
	return a.store.Ping(ctx) == nil
}

func (a *Authority) SetAgentEnabled(ctx context.Context, agentID string, enabled bool, actor string) error {
	if principal.IsIssued(agentID) {
		// An issuer principal has no registration of its own. The operator may
		// still switch it off; its keyless row records that, and every proof
		// its issuer signs for it then fails.
		if _, matched, _ := a.principals.list().Match(agentID); !matched {
			return store.ErrNotFound
		}
		return a.store.SetIssuedPrincipalEnabled(ctx, agentID, enabled, actor, a.now())
	}
	return a.store.SetAgentEnabled(ctx, agentID, enabled, actor, a.now())
}

// DeleteAgent deletes a disabled registered agent and its settled history.
// Issuer principals are refused: their row is what keeps a disabled
// principal disabled.
// ErrAgentReferenced refuses deleting an agent a request signer allows.
var ErrAgentReferenced = errors.New("agent_still_referenced")

func (a *Authority) DeleteAgent(ctx context.Context, agentID, actor string) error {
	if principal.IsIssued(agentID) {
		return store.ErrNotFound
	}
	if a.agentReferencedBySigner(agentID) {
		return ErrAgentReferenced
	}
	return a.store.DeleteAgent(ctx, agentID, actor, a.now())
}

func (a *Authority) SetServiceEnabled(ctx context.Context, serviceID string, enabled bool, actor string) error {
	return a.store.SetServiceEnabled(ctx, serviceID, enabled, actor, a.now())
}

func (a *Authority) RunMaintenance(ctx context.Context) {
	now := a.now()
	pending, _ := a.store.PendingNotifications(ctx, now, 30*time.Second, 50)
	for _, request := range pending {
		if adapter := a.channels[request.Channel.Adapter]; adapter != nil {
			_, _ = a.deliverRequest(ctx, adapter, request, "", true)
		}
	}
	// Pushes run in per-service workers; maintenance never waits on a slow
	// service.
	a.deliverRevocationNotifications(ctx)
	expired, _ := a.store.ExpireRequests(ctx, now, 100)
	for _, request := range expired {
		if adapter := a.channels[request.Channel.Adapter]; adapter != nil {
			_ = adapter.Settle(ctx, request, "expired", "system")
		}
	}
	cutoff := now.Add(-a.cfg().Audit.AuthorizationRetention.Std())
	_, _ = a.store.PruneAuthorizationEvents(ctx, cutoff, a.cfg().Audit.PruneBatchSize, now)
	// Rows outlive their attestation by the longest relayed attestation
	// lifetime, so a relay can still prove its inbound attestation was
	// consumed after that attestation expired.
	relayWindow := time.Duration(requestattestation.MaximumAttestationLifetimeSeconds) * time.Second
	_, _ = a.store.PruneRequestAttestationReplays(ctx, now.Add(-a.cfg().AttestationFutureClockSkew()-relayWindow), a.cfg().Audit.PruneBatchSize)
}

func randomNonce() (string, error) {
	value := make([]byte, 18)
	if _, err := rand.Read(value); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

// AuthenticateAttested verifies identity and exact wire binding without reading
// grants. Callers must still authorize every protected operation independently.
// It returns a *RequestRefusal error, answered with HTTP 400, for an
// include_session_id the service may not have, including a verified service
// identity's.
func (a *Authority) AuthenticateAttested(ctx context.Context, service domain.Service, input requestattestation.AuthenticationRequest) (requestattestation.AuthenticationResponse, error) {
	deny := func(reason string) requestattestation.AuthenticationResponse {
		return requestattestation.AuthenticationResponse{Version: requestattestation.AuthenticationVersion, Reason: reason}
	}
	if refusal := sessionIDRefusal(service, input.IncludePrincipal, input.IncludeSessionID); refusal != nil {
		return deny(refusal.Reason), refusal
	}
	if a.cfg().RequestAttestation == nil || input.Version != requestattestation.AuthenticationVersion || requestattestation.ValidateBinding(input.Observed) != nil || len(input.Attestation) > requestattestation.MaximumRelayedCompactBytes {
		return deny("request_attestation_invalid"), nil
	}
	verified, err := a.verifyBoundRequest(ctx, service.ID, input.Attestation, input.Observed)
	if err != nil {
		if refusal := unverifiedServiceSessionRefusal(service, input.Attestation, input.IncludePrincipal, input.IncludeSessionID); refusal != nil {
			return deny(refusal.Reason), refusal
		}
		return deny(err.Error()), nil
	}
	// A verified service identity may not have the raw session ID. Refused
	// before the replay claim, so the attestation is not consumed.
	if refusal := serviceIdentitySessionRefusal(verified, input.IncludeSessionID); refusal != nil {
		return deny(refusal.Reason), refusal
	}
	if retry, err := a.claimAuthentication(ctx, service.ID, verified, input.Observed, input.IncludePrincipal, input.IncludeSessionID); err != nil {
		result := deny(err.Error())
		result.Retry = retry
		if err.Error() == "authority_unavailable" {
			return result, err
		}
		return result, nil
	}
	expiry := verified.ExpiresAt()
	response := requestattestation.AuthenticationResponse{Version: requestattestation.AuthenticationVersion, Authenticated: true, AgentID: verified.Principal.AgentID, ExpiresAt: &expiry}
	if input.IncludePrincipal {
		response.Principal = verifiedPrincipal(identity.Principal{AgentID: verified.Principal.AgentID, SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID)}, verified, input.IncludeSessionID)
	}
	return response, nil
}

// claimAuthentication records the authentication-only replay claim of a
// verified request for serviceID. An exact repeat fails as replay_detected
// with retry true, and a changed request with the same jti as
// replay_conflict. A storage failure returns authority_unavailable.
func (a *Authority) claimAuthentication(ctx context.Context, serviceID string, verified requestattestation.VerifiedRequest, observed requestattestation.RequestBinding, includePrincipal, includeSessionID bool) (bool, error) {
	binding, err := requestattestation.CanonicalBinding(observed)
	if err != nil {
		return false, errors.New("request_binding_mismatch")
	}
	fields := []any{requestattestation.AuthenticationVersion, serviceID, verified.Principal, verified.Claims.SignerID, verified.KeyID, string(binding)}
	relay, err := relayFingerprint(verified)
	if err != nil {
		return false, errors.New("request_binding_mismatch")
	}
	if relay != nil {
		fields = append(fields, relay)
	}
	if includePrincipal {
		// Asking for the principal changes the answer, so it is part of the
		// replay input, as response_detail is for authorization.
		fields = append(fields, "include_principal")
	}
	if includeSessionID {
		fields = append(fields, "include_session_id")
	}
	encoded, err := json.Marshal(fields)
	if err != nil {
		return false, errors.New("authority_unavailable")
	}
	mac := hmac.New(sha256.New, a.cfg().ReplayFingerprintKey())
	_, _ = mac.Write(encoded)
	retry, conflict, err := a.store.ClaimAuthentication(ctx, serviceID, verified.ReplaySignerID(), verified.JTI(), base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), time.Unix(verified.ExpiresAt(), 0), a.now())
	switch {
	case err != nil:
		return false, errors.New("authority_unavailable")
	case conflict:
		return false, errors.New("replay_conflict")
	case retry:
		return true, errors.New("replay_detected")
	}
	return false, nil
}

// AuthorityRequest is the identity a Nebartva-Request header proves to the
// authority's own MCP endpoint. ApprovalChannel comes from the verified local
// assertion and is nil for a headless session. RelayID names the relay that
// forwarded a relayed attestation.
type AuthorityRequest struct {
	Principal       identity.Principal
	ApprovalChannel *domain.Channel
	RelayID         string
}

// AuthenticateAuthorityRequest verifies a request or relayed attestation
// addressed to the reserved AuthorityServiceID against the request the
// authority observed, with the same checks as AuthenticateAttested, and
// claims its jti. The error text is the denial reason.
func (a *Authority) AuthenticateAuthorityRequest(ctx context.Context, attestation string, observed requestattestation.RequestBinding) (AuthorityRequest, error) {
	verified, err := a.verifyBoundRequest(ctx, requestattestation.AuthorityServiceID, attestation, observed)
	if err != nil {
		return AuthorityRequest{}, err
	}
	if verified.Service {
		// MCP is for agents. A service identity uses the HTTP API.
		return AuthorityRequest{}, ErrServiceIdentityHTTPOnly
	}
	if _, err := a.claimAuthentication(ctx, requestattestation.AuthorityServiceID, verified, observed, false, false); err != nil {
		return AuthorityRequest{}, err
	}
	result := AuthorityRequest{
		Principal: identity.Principal{
			AgentID:            verified.Principal.AgentID,
			SessionFingerprint: identity.Fingerprint(a.cfg().FingerprintKey(), verified.Principal.SessionID),
			IssuedAt:           time.Unix(verified.Principal.IssuedAt, 0).UTC(),
		},
		ApprovalChannel: verified.Principal.ApprovalChannel,
	}
	if verified.Relay != nil {
		result.RelayID = verified.Relay.Claims.RelayID
	}
	return result, nil
}

// Shared by authentication and authorization: never trust decoded claims before
// both signature layers, registered identities, freshness and wire binding pass.
// A relayed attestation is dispatched on its typ and binds the observed
// request through its outer token.
func (a *Authority) verifyBoundRequest(ctx context.Context, serviceID, attestation string, observed requestattestation.RequestBinding) (requestattestation.VerifiedRequest, error) {
	if a.cfg().RequestAttestation == nil || len(attestation) > requestattestation.MaximumRelayedCompactBytes || requestattestation.ValidateBinding(observed) != nil {
		return requestattestation.VerifiedRequest{}, errors.New("request_attestation_invalid")
	}
	tokenType, err := requestattestation.TokenType(attestation)
	if err != nil {
		return requestattestation.VerifiedRequest{}, errors.New("request_attestation_invalid")
	}
	var verified requestattestation.VerifiedRequest
	switch tokenType {
	case requestattestation.AttestationType:
		verified, err = requestattestation.VerifyAttestation(attestation, a, a.principals, serviceID, a.now(), a.cfg().AttestationFutureClockSkew())
	case requestattestation.RelayedType:
		verified, err = requestattestation.VerifyRelayedAttestation(attestation, a, a.principals, serviceID, a.now(), a.cfg().AttestationFutureClockSkew())
	case requestattestation.ServiceAttestationType:
		verified, err = requestattestation.VerifyServiceAttestation(attestation, &a.services, serviceID, a.now(), a.cfg().AttestationFutureClockSkew())
	default:
		err = requestattestation.ErrInvalid
	}
	if err != nil {
		return requestattestation.VerifiedRequest{}, errors.New("request_attestation_invalid")
	}
	if !requestattestation.EqualBinding(verified.Binding(), observed) {
		return verified, errors.New("request_binding_mismatch")
	}
	if verified.Relay != nil {
		return verified, a.verifyRelayInbound(ctx, verified)
	}
	return verified, nil
}

// RelayInboundUnconsumedReason denies a relayed attestation whose inbound
// attestation the relay's own service has not yet authenticated or been
// allowed with.
const RelayInboundUnconsumedReason = "relay_inbound_unconsumed"

// verifyRelayInbound requires the relay's inbound service to be enabled and
// to have consumed the inbound attestation first, with an authentication or
// an allow. A relay therefore cannot forward a request its own service never
// accepted, and disabling that service stops every relayed request at once.
func (a *Authority) verifyRelayInbound(ctx context.Context, verified requestattestation.VerifiedRequest) error {
	inboundService := verified.Claims.ServiceID
	if _, err := a.store.Service(ctx, inboundService); err != nil {
		if errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrServiceDisabled) {
			return errors.New("request_attestation_invalid")
		}
		return errors.New("authority_unavailable")
	}
	consumed, err := a.store.AttestationConsumed(ctx, inboundService, verified.Claims.SignerID, verified.Claims.JTI)
	if err != nil {
		return errors.New("authority_unavailable")
	}
	if !consumed {
		return errors.New(RelayInboundUnconsumedReason)
	}
	return nil
}
