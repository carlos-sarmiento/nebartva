package nebartvaresource

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"time"
)

const (
	authorizationVersion  = "nebartva.request-authorization.v1"
	authenticationVersion = "nebartva.request-authentication.v1"
	maximumAnswerBytes    = 64 * 1024
	maximumTypeBytes      = 128
)

// Capability names the grant a route needs. The authority is always asked by
// session (scope "session"); a session ask is also covered by the agent's
// grants.
type Capability struct {
	// Type is 1 to 128 bytes, for example "example.access".
	Type string
	// Payload is any JSON-encodable value, or a json.RawMessage.
	Payload any
	// AllowTargetSubset lets a grant whose payload lists several targets
	// cover a payload naming some of them (the payload must be an object).
	AllowTargetSubset bool
	// AllowFieldSubset lets a grant cover a payload carrying a subset of its
	// fields.
	AllowFieldSubset bool
}

// DefaultCapability is <service_id>.access with payload {resource: service_id}.
func DefaultCapability(serviceID string) Capability {
	return Capability{Type: serviceID + ".access", Payload: map[string]string{"resource": serviceID}}
}

// DecisionPolicy refuses authority allows a route does not accept. A refusal
// is grant_required (403) with a Reason constant.
type DecisionPolicy struct {
	// RequireSessionScope refuses an allow covered by an agent-scope grant.
	RequireSessionScope bool
	// MaxRemainingTTL, when positive, refuses a standing allow or one whose
	// grant expires more than this long after now.
	MaxRemainingTTL time.Duration
	// RefuseStanding refuses a standing allow (expires_at null).
	RefuseStanding bool
}

// DiscoveryMode selects how [Authorizer.Verify] classifies a request.
type DiscoveryMode int

const (
	// DiscoveryAuto authenticates grant-free MCP discovery and authorizes
	// everything else. A route-selected capability always authorizes.
	DiscoveryAuto DiscoveryMode = iota
	// DiscoveryAuthenticate only authenticates the caller (identity, no
	// grant), for services that authorize locally.
	DiscoveryAuthenticate
	// DiscoveryAuthorize always authorizes, even when the body looks like
	// discovery.
	DiscoveryAuthorize
)

// Coverage is the opt-in coverage detail of an allow.
type Coverage struct {
	// CoveredBy is the scope of the grant that covered the ask.
	CoveredBy  string
	Standing   bool
	Overridden bool
}

// Authorization is a verified allow.
type Authorization struct {
	Principal Principal
	GrantID   string
	// Scope is the scope of the grant that matched: "session" or "agent".
	Scope string
	// ExpiresAt is nil for standing access.
	ExpiresAt *time.Time
	// RequestChannel is the originating channel when requested and known.
	RequestChannel string
	// Coverage is set when the coverage detail was requested.
	Coverage *Coverage
	// Capability is the capability that was authorized.
	Capability Capability
}

// Authentication is a verified identity without a grant.
type Authentication struct {
	Principal Principal
	ExpiresAt time.Time
}

// VerifiedKind tells which check produced a [Verified].
type VerifiedKind int

const (
	KindAuthorization VerifiedKind = iota + 1
	KindAuthentication
)

// Verified is the outcome of [Authorizer.Verify]: exactly one of
// Authorization and Authentication is set, per Kind.
type Verified struct {
	Kind           VerifiedKind
	Principal      Principal
	Authorization  *Authorization
	Authentication *Authentication
}

// AgentID is the verified agent.
func (v *Verified) AgentID() string { return v.Principal.AgentID }

// Option customizes one [Authorizer.Verify], [Authorizer.Authorize], or
// [Authorizer.Authenticate] call.
type Option func(*callOptions)

type callOptions struct {
	capability             *Capability
	policy                 DecisionPolicy
	mode                   DiscoveryMode
	discovery              DiscoveryOptions
	requestChannel         bool
	coverage               bool
	sessionID              bool
	onDenial               bool
	rejectOtherCredentials bool
	attestation            *string
	parsedCall             *RPCCall
	parsedCallLoaded       bool
	// onMCP: the request's routing path is one of the MCP paths, where a
	// service identity is refused.
	onMCP bool
	// direct: Authorize or Authenticate, which use the default MCP paths;
	// only Verify honours WithDiscoveryOptions for the refusal.
	direct bool
}

// WithCapability selects the route's capability. It is always authorized,
// never treated as discovery.
func WithCapability(capability Capability) Option {
	return func(o *callOptions) { o.capability = &capability }
}

// WithPolicy applies a decision policy to an allow.
func WithPolicy(policy DecisionPolicy) Option {
	return func(o *callOptions) { o.policy = policy }
}

// WithDiscoveryMode forces authenticate-only or authorize.
func WithDiscoveryMode(mode DiscoveryMode) Option {
	return func(o *callOptions) { o.mode = mode }
}

// WithDiscoveryOptions extends discovery paths and methods.
func WithDiscoveryOptions(options DiscoveryOptions) Option {
	return func(o *callOptions) { o.discovery = options }
}

// WithRequestChannel asks for the originating request channel on an allow.
func WithRequestChannel() Option {
	return func(o *callOptions) { o.requestChannel = true }
}

// WithCoverage asks for the coverage detail (response_detail "coverage").
func WithCoverage() Option {
	return func(o *callOptions) { o.coverage = true }
}

// WithSessionID asks for the raw session ID in the principal
// (include_session_id), on authorization and authentication alike. The
// authority honours it only for a service whose registration sets
// expose_session_id; otherwise the call fails with
// session_id_not_permitted (500).
func WithSessionID() Option {
	return func(o *callOptions) { o.sessionID = true }
}

// WithPrincipalOnDenial asks for the verified principal on a denial too
// (include_principal_on_denial); it is then [Error.Principal] on the 403.
// The authority honours it only for a relay whose registration sets
// expose_principal_on_denial; otherwise the call fails with
// principal_on_denial_not_permitted (500).
func WithPrincipalOnDenial() Option {
	return func(o *callOptions) { o.onDenial = true }
}

// WithRejectOtherCredentials refuses (401 headers_invalid) an Authorization,
// Cookie, or Agent-Session header alongside the attestation.
func WithRejectOtherCredentials() Option {
	return func(o *callOptions) { o.rejectOtherCredentials = true }
}

// WithAttestation checks this attestation instead of the Nebartva-Request
// header, which is then ignored, for a request that carries one attestation
// per needed grant. Call [Authorizer.Authorize] once per attestation and
// capability. Empty is attestation_required; padded, comma-joined, or over
// 64 KiB is headers_invalid.
func WithAttestation(attestation string) Option {
	return func(o *callOptions) { o.attestation = &attestation }
}

// withParsedCall lets the middleware reuse its parse of the body.
func withParsedCall(call *RPCCall) Option {
	return func(o *callOptions) { o.parsedCall, o.parsedCallLoaded = call, true }
}

// AuthorizerOption customizes [NewAuthorizer].
type AuthorizerOption func(*Authorizer)

// WithTransport replaces the HTTP transport (for tests or a custom TLS
// configuration). Redirects are never followed and the configured timeout
// stays a total deadline.
func WithTransport(transport http.RoundTripper) AuthorizerOption {
	return func(a *Authorizer) { a.client.Transport = transport }
}

// WithDefaultCapability replaces <service_id>.access as the capability
// authorized when a call names none. Unlike [WithCapability] it does not
// disable discovery. An invalid capability fails every call as a usage error.
func WithDefaultCapability(capability Capability) AuthorizerOption {
	return func(a *Authorizer) { a.defaultCapability = &capability }
}

// WithClock replaces the clock used to check expiries.
func WithClock(now func() time.Time) AuthorizerOption {
	return func(a *Authorizer) { a.now = now }
}

// Authorizer calls the authority for one service. It holds no per-request
// state and is safe for concurrent use.
type Authorizer struct {
	config            Config
	client            *http.Client
	now               func() time.Time
	defaultCapability *Capability
}

// NewAuthorizer builds an authorizer for a loaded configuration. The default
// transport trusts exactly the pinned Mozilla roots ([TrustRootsPEM]), plus
// the ca_file roots when configured.
func NewAuthorizer(config *Config, options ...AuthorizerOption) *Authorizer {
	transport := trustTransport(config.CAPEM)
	authorizer := &Authorizer{
		config: *config,
		client: &http.Client{
			Transport: transport,
			Timeout:   config.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}
	for _, option := range options {
		option(authorizer)
	}
	return authorizer
}

// Config returns the authorizer's configuration.
func (a *Authorizer) Config() *Config {
	config := a.config
	return &config
}

func collect(options []Option) callOptions {
	var settings callOptions
	for _, option := range options {
		option(&settings)
	}
	return settings
}

// Verify is the framework-agnostic core: it observes the request, classifies
// discovery, calls the authority, validates the answer strictly, applies the
// decision policy, and returns the verified principal. Failures are
// [*Error] values with the documented status and category; a programming
// error (an invalid capability or precomputed digest) is a plain error.
func (a *Authorizer) Verify(ctx context.Context, facts RequestFacts, options ...Option) (*Verified, error) {
	settings := collect(options)
	if settings.direct {
		settings.onMCP = DiscoveryOptions{}.onPath(facts.RoutingPath())
	} else {
		settings.onMCP = settings.discovery.onPath(facts.RoutingPath())
	}
	attestation, observed, err := a.observe(facts, settings)
	if err != nil {
		return nil, err
	}
	authenticate := false
	switch settings.mode {
	case DiscoveryAuthenticate:
		authenticate = true
	case DiscoveryAuto:
		authenticate = settings.capability == nil && a.discovery(facts, settings)
	}
	if authenticate {
		authentication, err := a.authenticate(ctx, attestation, observed, settings.sessionID)
		if err != nil {
			return nil, err
		}
		if settings.onMCP && IsServiceIdentityID(authentication.Principal.AgentID) {
			return nil, serviceIdentityHTTPOnly()
		}
		return &Verified{Kind: KindAuthentication, Principal: authentication.Principal, Authentication: authentication}, nil
	}
	authorization, err := a.authorize(ctx, attestation, observed, settings)
	if err != nil {
		return nil, err
	}
	return &Verified{Kind: KindAuthorization, Principal: authorization.Principal, Authorization: authorization}, nil
}

// Authorize always authorizes (never discovery) with the selected or default
// capability.
func (a *Authorizer) Authorize(ctx context.Context, facts RequestFacts, options ...Option) (*Authorization, error) {
	verified, err := a.Verify(ctx, facts, append(options, WithDiscoveryMode(DiscoveryAuthorize), directCall)...)
	if err != nil {
		return nil, err
	}
	return verified.Authorization, nil
}

// Authenticate verifies identity only, through /v1/request-authenticate.
func (a *Authorizer) Authenticate(ctx context.Context, facts RequestFacts, options ...Option) (*Authentication, error) {
	verified, err := a.Verify(ctx, facts, append(options, WithDiscoveryMode(DiscoveryAuthenticate), directCall)...)
	if err != nil {
		return nil, err
	}
	return verified.Authentication, nil
}

// directCall marks Authorize and Authenticate: a service identity is refused
// on the default MCP paths, whatever WithDiscoveryOptions names.
func directCall(o *callOptions) { o.direct = true }

func (a *Authorizer) observe(facts RequestFacts, settings callOptions) (string, ObservedRequest, error) {
	var options []Option
	if settings.attestation != nil {
		options = append(options, WithAttestation(*settings.attestation))
	}
	if settings.rejectOtherCredentials {
		options = append(options, WithRejectOtherCredentials())
	}
	return Observe(facts, options...)
}

func (a *Authorizer) discovery(facts RequestFacts, settings callOptions) bool {
	body := facts.Body
	if facts.BodySHA256 != "" {
		// A precomputed digest is never discovery.
		return false
	}
	parse := ParseRPCCall
	if settings.parsedCallLoaded {
		parse = func([]byte) *RPCCall { return settings.parsedCall }
	}
	return isDiscovery(facts.Method, facts.RoutingPath(), body, parse, settings.discovery)
}

type wireCapability struct {
	Type              string `json:"type"`
	Payload           any    `json:"payload"`
	Scope             string `json:"scope"`
	AllowTargetSubset bool   `json:"allow_target_subset,omitempty"`
	AllowFieldSubset  bool   `json:"allow_field_subset,omitempty"`
}

type authorizationRequest struct {
	Version               string            `json:"version"`
	Attestation           string            `json:"request_attestation"`
	Observed              ObservedRequest   `json:"observed_request"`
	Capability            wireCapability    `json:"capability"`
	Operation             map[string]string `json:"operation"`
	IncludePrincipal      bool              `json:"include_principal"`
	IncludeRequestChannel bool              `json:"include_request_channel,omitempty"`
	ResponseDetail        string            `json:"response_detail,omitempty"`
	IncludeSessionID      bool              `json:"include_session_id,omitempty"`
	IncludeOnDenial       bool              `json:"include_principal_on_denial,omitempty"`
}

type authenticationRequest struct {
	Version          string          `json:"version"`
	Attestation      string          `json:"request_attestation"`
	Observed         ObservedRequest `json:"observed_request"`
	IncludePrincipal bool            `json:"include_principal"`
	IncludeSessionID bool            `json:"include_session_id,omitempty"`
}

// The authority's 400 refusals of an opt-in the service may not have; each is
// also the error category. A verified service identity asking for a session ID
// is refused with CategoryServiceIdentityHTTPOnly, which maps to its 403.
const (
	sessionIDNotPermitted         = "session_id_not_permitted"
	principalOnDenialNotPermitted = "principal_on_denial_not_permitted"
)

// reasonPattern is an authority reason worth echoing; anything else is dropped.
var reasonPattern = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

func reasonOf(answer map[string]any) string {
	reason, _ := answer["reason"].(string)
	if !reasonPattern.MatchString(reason) {
		return ""
	}
	return reason
}

// checkPolicy refuses, as a usage error, a negative MaxRemainingTTL or one
// that is not a whole number of seconds; zero means unset.
func checkPolicy(policy DecisionPolicy) error {
	if policy.MaxRemainingTTL < 0 || policy.MaxRemainingTTL%time.Second != 0 {
		return errors.New("nebartva: MaxRemainingTTL is a positive whole number of seconds, or zero for none")
	}
	return nil
}

var requestChannelPattern = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}(?:-subagent)?:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func (a *Authorizer) authorize(ctx context.Context, attestation string, observed ObservedRequest, settings callOptions) (*Authorization, error) {
	capability := DefaultCapability(a.config.ServiceID)
	if a.defaultCapability != nil {
		capability = *a.defaultCapability
	}
	if settings.capability != nil {
		capability = *settings.capability
	}
	if err := checkPolicy(settings.policy); err != nil {
		return nil, err
	}
	if capability.Type == "" || len(capability.Type) > maximumTypeBytes {
		return nil, errors.New("nebartva: a capability type is 1 to 128 bytes")
	}
	if payload, err := marshalJSON(capability.Payload); err != nil || !strictValid(payload) {
		return nil, errors.New("nebartva: a capability payload must encode as strict JSON")
	}
	operation := map[string]string{}
	if observed.IdempotencyKey != "" {
		operation["operation_id"] = observed.IdempotencyKey
	}
	request := authorizationRequest{
		Version:     authorizationVersion,
		Attestation: attestation,
		Observed:    observed,
		Capability: wireCapability{
			Type:              capability.Type,
			Payload:           capability.Payload,
			Scope:             "session",
			AllowTargetSubset: capability.AllowTargetSubset,
			AllowFieldSubset:  capability.AllowFieldSubset,
		},
		Operation:             operation,
		IncludePrincipal:      true,
		IncludeRequestChannel: settings.requestChannel,
		IncludeSessionID:      settings.sessionID,
		IncludeOnDenial:       settings.onDenial,
	}
	if settings.coverage {
		request.ResponseDetail = "coverage"
	}
	var refusals []string
	if settings.sessionID {
		refusals = append(refusals, sessionIDNotPermitted, CategoryServiceIdentityHTTPOnly)
	}
	if settings.onDenial {
		refusals = append(refusals, principalOnDenialNotPermitted)
	}
	answer, err := a.post(ctx, "/v1/request-authorize", request, authorizationVersion, refusals)
	if err != nil {
		return nil, err
	}
	now := a.now().Unix()
	if answer["version"] != authorizationVersion {
		return nil, unavailable("unexpected authorization version")
	}
	allowed, ok := answer["allowed"].(bool)
	if !ok {
		return nil, unavailable("allowed is not a boolean")
	}
	retry, ok := answer["retry"].(bool)
	if !ok {
		return nil, unavailable("retry is not a boolean")
	}
	expiresRaw, present := answer["expires_at"]
	if !present {
		return nil, unavailable("expires_at is missing")
	}
	var expiresAt *int64
	if expiresRaw != nil {
		value, ok := jsonInteger(expiresRaw)
		if !ok {
			return nil, unavailable("expires_at is not an integer")
		}
		expiresAt = &value
	}
	if !allowed {
		var denied *Principal
		if raw, present := answer["principal"]; present {
			if !settings.onDenial {
				return nil, unavailable("a denial carries a principal")
			}
			principal, err := principalFrom(raw, settings.sessionID)
			if err != nil {
				return nil, unavailable("a denial carries an invalid principal")
			}
			denied = &principal
		}
		denial := newError(http.StatusForbidden, CategoryGrantRequired, "")
		reason := reasonOf(answer)
		denial.Principal = denied
		denial.Reason = reason
		denial.ServiceID = a.config.ServiceID
		denial.Capability = &capability
		return nil, denial
	}
	grantID, ok := answer["grant_id"].(string)
	if !ok || grantID == "" {
		return nil, unavailable("an allow needs a grant_id")
	}
	scope, _ := answer["scope"].(string)
	if scope != "session" && scope != "agent" {
		return nil, unavailable("an allow needs scope session or agent")
	}
	if reason, present := answer["reason"]; present && reason != nil && reason != "" {
		return nil, unavailable("an allow carries a reason")
	}
	if expiresAt != nil && *expiresAt <= now {
		return nil, unavailable("the allow has expired")
	}
	principal, err := principalFrom(answer["principal"], settings.sessionID)
	if err != nil {
		return nil, unavailable("an allow needs a valid principal")
	}
	authorization := &Authorization{Principal: principal, GrantID: grantID, Scope: scope, Capability: capability}
	if expiresAt != nil {
		value := time.Unix(*expiresAt, 0).UTC()
		authorization.ExpiresAt = &value
	}
	if settings.requestChannel {
		if raw, present := answer["request_channel"]; present && raw != nil {
			channel, ok := raw.(string)
			if !ok || !requestChannelPattern.MatchString(channel) {
				return nil, unavailable("request_channel is malformed")
			}
			authorization.RequestChannel = channel
		}
	}
	if settings.coverage {
		coverage, err := coverageFrom(answer)
		if err != nil {
			return nil, err
		}
		authorization.Coverage = coverage
	}
	if retry {
		// An exact replay of an attestation already used: the authority
		// repeats its recorded allow. A fresh attestation is needed.
		return nil, newError(http.StatusUnauthorized, CategoryReplayDetected, "the request attestation was already used")
	}
	if settings.onMCP && IsServiceIdentityID(principal.AgentID) {
		// Refused before any decision policy: no policy makes MCP right.
		return nil, serviceIdentityHTTPOnly()
	}
	if err := a.applyPolicy(settings.policy, authorization, expiresAt, now); err != nil {
		return nil, err
	}
	return authorization, nil
}

// coverageFrom reads the opt-in coverage detail of an allow. An authority
// that predates the detail omits all three members (nil coverage); members
// that are present must be well formed, and then all three are required.
func coverageFrom(answer map[string]any) (*Coverage, error) {
	// A null member counts as absent; coverage is all three members or none.
	hasCoveredBy := answer["covered_by"] != nil
	hasStanding := answer["standing"] != nil
	hasOverridden := answer["overridden"] != nil
	if !hasCoveredBy && !hasStanding && !hasOverridden {
		return nil, nil
	}
	coveredBy, _ := answer["covered_by"].(string)
	standing, standingOK := answer["standing"].(bool)
	overridden, overriddenOK := answer["overridden"].(bool)
	if (coveredBy != "session" && coveredBy != "agent") || !standingOK || !overriddenOK {
		return nil, unavailable("coverage detail is malformed")
	}
	return &Coverage{CoveredBy: coveredBy, Standing: standing, Overridden: overridden}, nil
}

func (a *Authorizer) applyPolicy(policy DecisionPolicy, authorization *Authorization, expiresAt *int64, now int64) error {
	refuse := func(reason string) error {
		denial := newError(http.StatusForbidden, CategoryGrantRequired, "the route's decision policy refused the allow")
		denial.Reason = reason
		denial.ServiceID = a.config.ServiceID
		capability := authorization.Capability
		denial.Capability = &capability
		return denial
	}
	standing := expiresAt == nil
	if policy.RequireSessionScope && authorization.Scope != "session" {
		return refuse(ReasonSessionScopeRequired)
	}
	if policy.RefuseStanding && standing {
		return refuse(ReasonStandingRefused)
	}
	if policy.MaxRemainingTTL > 0 {
		limit := int64(policy.MaxRemainingTTL / time.Second)
		if expiresAt == nil || *expiresAt-now > limit {
			return refuse(ReasonRemainingTTLExceeded)
		}
	}
	return nil
}

func (a *Authorizer) authenticate(ctx context.Context, attestation string, observed ObservedRequest, includeSessionID bool) (*Authentication, error) {
	answer, err := a.post(ctx, "/v1/request-authenticate", authenticationRequest{
		Version:          authenticationVersion,
		Attestation:      attestation,
		Observed:         observed,
		IncludePrincipal: true,
		IncludeSessionID: includeSessionID,
	}, authenticationVersion, sessionIDRefusals(includeSessionID))
	if err != nil {
		return nil, err
	}
	now := a.now().Unix()
	if answer["version"] != authenticationVersion {
		return nil, unavailable("unexpected authentication version")
	}
	authenticated, ok := answer["authenticated"].(bool)
	if !ok {
		return nil, unavailable("authenticated is not a boolean")
	}
	retry, ok := answer["retry"].(bool)
	if !ok {
		return nil, unavailable("retry is not a boolean")
	}
	if !authenticated {
		if reason, _ := answer["reason"].(string); reason == "replay_detected" {
			// The authority's answer to an attestation already used.
			return nil, newError(http.StatusUnauthorized, CategoryReplayDetected, "the request attestation was already used")
		}
		refused := newError(http.StatusUnauthorized, CategoryIdentityInvalid, "Nebartva did not authenticate the request")
		refused.Reason = reasonOf(answer)
		return nil, refused
	}
	agent, ok := answer["agent_id"].(string)
	if !ok || !ValidAgentID(agent) {
		return nil, unavailable("authenticated identity needs a valid agent_id")
	}
	expiresAt, ok := jsonInteger(answer["expires_at"])
	if !ok || expiresAt <= now {
		return nil, unavailable("authenticated identity needs a future integer expires_at")
	}
	if reason, present := answer["reason"]; present && reason != nil && reason != "" {
		return nil, unavailable("authenticated identity carries a reason")
	}
	principal, err := principalFrom(answer["principal"], includeSessionID)
	if err != nil || principal.AgentID != agent {
		return nil, unavailable("authenticated identity needs a matching valid principal")
	}
	if retry {
		return nil, newError(http.StatusUnauthorized, CategoryReplayDetected, "the request attestation was already used")
	}
	return &Authentication{Principal: principal, ExpiresAt: time.Unix(expiresAt, 0).UTC()}, nil
}

func sessionIDRefusals(includeSessionID bool) []string {
	if includeSessionID {
		return []string{sessionIDNotPermitted, CategoryServiceIdentityHTTPOnly}
	}
	return nil
}

// post sends one authority call and returns its strictly decoded JSON object.
// Every transport failure, redirect, non-200 status, oversized body, or
// malformed answer is authority_unavailable. A 400 answer of version that
// refuses a requested opt-in (a reason in refusals) is that reason's
// category (500).
func (a *Authorizer) post(ctx context.Context, path string, body any, version string, refusals []string) (map[string]any, error) {
	encoded, err := marshalJSON(body)
	if err != nil {
		return nil, errors.New("nebartva: the authority request could not be encoded")
	}
	data, err := a.call(ctx, http.MethodPost, path, encoded, len(refusals) > 0)
	if errors.Is(err, errBadRequest) {
		answer, decodeErr := decodeAnswer(data)
		decision, ok := answer["allowed"]
		if !ok {
			decision = answer["authenticated"]
		}
		_, principal := answer["principal"]
		reason, _ := answer["reason"].(string)
		if decodeErr == nil && answer["version"] == version && decision == false && !principal {
			for _, refusal := range refusals {
				if reason != refusal {
					continue
				}
				// The authority verified a service identity that asked for a
				// session ID it cannot have. That is the same answer the
				// package gives locally for a service identity on an MCP path.
				if refusal == CategoryServiceIdentityHTTPOnly {
					return nil, serviceIdentityHTTPOnly()
				}
				return nil, newError(http.StatusInternalServerError, refusal, "this service's registration does not permit the requested opt-in")
			}
		}
		return nil, unavailable("the authority answered with an unexpected status")
	}
	if err != nil {
		return nil, err
	}
	return decodeAnswer(data)
}

func decodeAnswer(data []byte) (map[string]any, error) {
	value, err := decodeStrict(data)
	if err != nil {
		return nil, unavailable("the authority answer is not strict JSON")
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, unavailable("the authority answer is not an object")
	}
	return object, nil
}

// call performs one request and returns a 200 body of at most 64 KiB. A 404
// is reported as errNotFound for grant status reads. With badRequest, a 400
// body of at most 64 KiB is returned with errBadRequest.
func (a *Authorizer) call(ctx context.Context, method, path string, body []byte, badRequest bool) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, a.config.Timeout)
	defer cancel()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, a.config.endpoint(path), reader)
	if err != nil {
		return nil, unavailable("the authority request could not be built")
	}
	request.Header.Set("Authorization", "Bearer "+a.config.ServiceToken.Value())
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := a.client.Do(request)
	if err != nil {
		return nil, unavailable("the authority is unreachable")
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound && method == http.MethodGet {
		return nil, errNotFound
	}
	refused := badRequest && response.StatusCode == http.StatusBadRequest
	if response.StatusCode != http.StatusOK && !refused {
		return nil, unavailable("the authority answered with an unexpected status")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maximumAnswerBytes+1))
	if err != nil {
		return nil, unavailable("the authority answer could not be read")
	}
	if len(data) > maximumAnswerBytes {
		return nil, unavailable("the authority answer exceeds 64 KiB")
	}
	if refused {
		return data, errBadRequest
	}
	return data, nil
}

var (
	errNotFound   = errors.New("not found")
	errBadRequest = errors.New("bad request")
)

// marshalPayload is the canonical encoding of a capability payload for
// renderers.
func marshalPayload(payload any) json.RawMessage {
	data, err := marshalJSON(payload)
	if err != nil {
		return nil
	}
	return data
}
