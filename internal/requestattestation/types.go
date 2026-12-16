package requestattestation

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/principal"
)

const (
	LocalAssertionVersion = "nebartva.local-session.v1"
	ApprovalProofVersion  = "nebartva.approval-session.v1"
	SignerProtocolVersion = "nebartva.signer.v1"
	AttestationVersion    = "nebartva.request-attestation.v1"
	AuthorizationVersion  = "nebartva.request-authorization.v1"
	LocalAudience         = "nebartva-local-signer"
	ApprovalAudience      = "nebartva-authority"
	LocalAssertionType    = "nebartva-local-session+jws"
	ApprovalProofType     = "nebartva-approval-session+jws"
	AttestationType       = "nebartva-request-attestation+jws"
	RelayedVersion        = "nebartva.relayed-attestation.v1"
	RelayedType           = "nebartva-relayed-attestation+jws"
	MaximumCompactBytes   = 16 * 1024
	// MaximumRelayedCompactBytes bounds a relayed attestation, which nests a
	// complete request attestation. Every other token keeps the 16 KiB bound.
	MaximumRelayedCompactBytes = 32 * 1024
	// RelayReplayPrefix namespaces relay replay rows. Signer IDs cannot
	// contain a colon, so the two never collide.
	RelayReplayPrefix = "relay:"
	OperatorAdapter   = "operator"
	OperatorTarget    = "ui"
	WebhookAdapter    = "webhook"
	// MaximumAttestationLifetimeSeconds bounds exp - iat of request and
	// relayed attestations. Replay rows outlive their attestation by this much
	// so a relayed attestation can still prove its inbound was consumed.
	MaximumAttestationLifetimeSeconds = 60
	MaximumBodyBytes                  = 16 * 1024 * 1024
	ApprovalProofEnv                  = "NEBARTVA_APPROVAL_ASSERTION"
	ApprovalProofHeader               = "Agent-Approval-Assertion"
	// AuthorityServiceID is the reserved audience of request and relayed
	// attestations presented to the authority's own MCP endpoint. No service
	// may be registered under it, but signers may attest it and relays may allow it.
	AuthorityServiceID = domain.AuthorityServiceID
	// RequestHeader carries a request or relayed attestation.
	RequestHeader = "Nebartva-Request"
)

var (
	ErrInvalid = errors.New("request_attestation_invalid")
	idPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// LocalAssertionClaims is the nebartva.local-session.v1 payload. The optional
// ApprovalChannel is the session's approval destination; only the authority's
// own MCP endpoint reads it, from a request attestation addressed to
// AuthorityServiceID. Headless sessions omit it.
type LocalAssertionClaims struct {
	Version         string          `json:"version"`
	AgentID         string          `json:"agent_id"`
	SessionID       string          `json:"session_id"`
	RuntimeID       string          `json:"runtime_id"`
	IssuedAt        int64           `json:"iat"`
	ExpiresAt       int64           `json:"exp"`
	Audience        string          `json:"aud"`
	ApprovalChannel *domain.Channel `json:"approval_channel,omitempty"`
}

func (LocalAssertionClaims) String() string   { return "[REDACTED local session assertion claims]" }
func (LocalAssertionClaims) GoString() string { return "[REDACTED local session assertion claims]" }

type ApprovalProofClaims struct {
	Version         string          `json:"version"`
	AgentID         string          `json:"agent_id"`
	SessionID       string          `json:"session_id"`
	RuntimeID       string          `json:"runtime_id"`
	IssuedAt        int64           `json:"iat"`
	ExpiresAt       int64           `json:"exp"`
	Audience        string          `json:"aud"`
	ApprovalChannel *domain.Channel `json:"approval_channel,omitempty"`
}

func (ApprovalProofClaims) String() string   { return "[REDACTED approval proof claims]" }
func (ApprovalProofClaims) GoString() string { return "[REDACTED approval proof claims]" }

type SignerRequest struct {
	Version   string `json:"version"`
	Assertion string `json:"assertion"`
	ServiceID string `json:"service_id,omitempty"`
	// ServiceAlias is accepted only for older socket clients. New clients send ServiceID.
	ServiceAlias   string            `json:"service_alias,omitempty"`
	Method         string            `json:"method"`
	PathQuery      string            `json:"path_query"`
	Headers        map[string]string `json:"headers"`
	BodyBase64     string            `json:"body_b64"`
	BodySHA256     string            `json:"body_sha256,omitempty"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

func (SignerRequest) String() string   { return "[REDACTED signer request]" }
func (SignerRequest) GoString() string { return "[REDACTED signer request]" }

type SignerResponse struct {
	Version       string `json:"version"`
	Attestation   string `json:"attestation"`
	CorrelationID string `json:"correlation_id"`
	ExpiresAt     int64  `json:"expires_at"`
}

func (SignerResponse) String() string   { return "[REDACTED signer response]" }
func (SignerResponse) GoString() string { return "[REDACTED signer response]" }

type ErrorResponse struct {
	Version string `json:"version"`
	Error   string `json:"error"`
}

type RequestBinding struct {
	Method         string            `json:"method"`
	PathQuery      string            `json:"path_query"`
	Headers        map[string]string `json:"headers"`
	BodySHA256     string            `json:"body_sha256"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

type AttestationClaims struct {
	Version   string         `json:"version"`
	SignerID  string         `json:"signer_id"`
	Assertion string         `json:"assertion"`
	ServiceID string         `json:"aud"`
	Request   RequestBinding `json:"request"`
	JTI       string         `json:"jti"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
}

func (AttestationClaims) String() string   { return "[REDACTED request attestation claims]" }
func (AttestationClaims) GoString() string { return "[REDACTED request attestation claims]" }

// RelayedAttestationClaims let a registered relay forward a rewritten request
// on behalf of the principal of the inbound attestation it received. Request
// binds the rewritten request the upstream observes.
type RelayedAttestationClaims struct {
	Version   string         `json:"version"`
	RelayID   string         `json:"relay_id"`
	ServiceID string         `json:"aud"`
	Inbound   string         `json:"inbound"`
	Request   RequestBinding `json:"request"`
	JTI       string         `json:"jti"`
	IssuedAt  int64          `json:"iat"`
	ExpiresAt int64          `json:"exp"`
}

func (RelayedAttestationClaims) String() string   { return "[REDACTED relayed attestation claims]" }
func (RelayedAttestationClaims) GoString() string { return "[REDACTED relayed attestation claims]" }

// Capability names the exact grant a service checks. Scope is optional:
// omitted or "session" asks whether the verified session is covered, by a
// session grant or by the agent's grant. "agent" is the deprecated agent-only
// ask kept for services that have not migrated. AllowAgentFallback is accepted
// for compatibility; session asks always fall back to agent grants.
type Capability struct {
	Type               string          `json:"type"`
	Payload            json.RawMessage `json:"payload"`
	Scope              domain.Scope    `json:"scope,omitempty"`
	AllowAgentFallback bool            `json:"allow_agent_fallback,omitempty"`
	AllowFieldSubset   bool            `json:"allow_field_subset,omitempty"`
	// AllowTargetSubset lets a grant whose payload lists several targets
	// cover a payload naming some of them; the payload must be a JSON object.
	AllowTargetSubset bool `json:"allow_target_subset,omitempty"`
}

// EffectiveScope is the scope an authorization ask is evaluated with: an
// omitted scope is a session ask.
func (c Capability) EffectiveScope() domain.Scope {
	if c.Scope == "" {
		return domain.ScopeSession
	}
	return c.Scope
}

type OperationMetadata struct {
	CorrelationID string `json:"correlation_id,omitempty"`
	OperationID   string `json:"operation_id,omitempty"`
	ExpectedRev   string `json:"expected_revision,omitempty"`
}

type AuthorizationRequest struct {
	Version     string            `json:"version"`
	Attestation string            `json:"request_attestation"`
	Observed    RequestBinding    `json:"observed_request"`
	Capability  Capability        `json:"capability"`
	Operation   OperationMetadata `json:"operation"`
	// ResponseDetail optionally asks for coverage fields in the response. Only
	// domain.ResponseDetailCoverage is accepted; omitted keeps the V1 shape.
	ResponseDetail string `json:"response_detail,omitempty"`
	// IncludePrincipal asks for the verified principal in an allow. Services
	// must take identity from it rather than decode the attestation, which
	// may be a relayed attestation. Omitted keeps the V1 response shape.
	IncludePrincipal bool `json:"include_principal,omitempty"`
	// IncludeRequestChannel asks for channel provenance derived from the verified
	// session on an allow. It never exposes the raw session ID.
	IncludeRequestChannel bool `json:"include_request_channel,omitempty"`
	// IncludeSessionID asks for the raw session ID in the principal. It
	// requires include_principal, and the authority refuses it (HTTP 400,
	// session_id_not_permitted) unless the calling service's registration
	// sets expose_session_id. Even a service that sets it is refused for a
	// service identity, whose session ID is synthetic: HTTP 400
	// service_identity_http_only, after the attestation verifies.
	IncludeSessionID bool `json:"include_session_id,omitempty"`
	// IncludePrincipalOnDenial asks for the verified principal on a denial
	// too, once the attestation verified. It requires include_principal, and
	// the authority refuses it (HTTP 400, principal_on_denial_not_permitted)
	// unless the calling service's registration sets
	// expose_principal_on_denial and the service is a relay signer.
	IncludePrincipalOnDenial bool `json:"include_principal_on_denial,omitempty"`
}

func (AuthorizationRequest) String() string   { return "[REDACTED authorization request]" }
func (AuthorizationRequest) GoString() string { return "[REDACTED authorization request]" }

// AuthorizationResponse is the V1 answer. CoveredBy, Standing, and Overridden
// are present only when the request opted in with response_detail "coverage".
type AuthorizationResponse struct {
	Version       string        `json:"version"`
	Allowed       bool          `json:"allowed"`
	GrantID       string        `json:"grant_id,omitempty"`
	Scope         domain.Scope  `json:"scope,omitempty"`
	ExpiresAt     *int64        `json:"expires_at"`
	Reason        string        `json:"reason,omitempty"`
	CorrelationID string        `json:"correlation_id,omitempty"`
	Retry         bool          `json:"retry"`
	CoveredBy     *domain.Scope `json:"covered_by,omitempty"`
	Standing      *bool         `json:"standing,omitempty"`
	Overridden    *bool         `json:"overridden,omitempty"`
	// Principal is present only in an allow whose request set
	// include_principal, or in a denial after verification whose request set
	// include_principal_on_denial.
	Principal *VerifiedPrincipal `json:"principal,omitempty"`
	// RequestChannel is absent without opt-in, on denial, or for a session
	// whose ID does not identify an originating channel.
	RequestChannel string `json:"request_channel,omitempty"`
}

// VerifiedPrincipal is the identity Nebartva verified for a request. For a
// relayed attestation it is the principal of the nested inbound attestation,
// and RelayID names the relay that forwarded the request.
// SessionFingerprint is the same keyed fingerprint validation callbacks
// receive. SessionID is the raw session ID the fingerprint is derived from
// (the inbound session for a relayed attestation); it is present only when
// the request set include_session_id and the service's registration permits
// it.
type VerifiedPrincipal struct {
	AgentID            string `json:"agent_id"`
	RuntimeID          string `json:"runtime_id"`
	SessionFingerprint string `json:"session_fingerprint"`
	RelayID            string `json:"relay_id,omitempty"`
	SessionID          string `json:"session_id,omitempty"`
}

// Refusal reasons for include_session_id. Each is answered with HTTP 400 and
// leaves the attestation unconsumed: the two below are decided before
// verification, ServiceIdentityHTTPOnlyReason after it and before the replay
// claim.
const (
	SessionIDNotPermittedReason      = "session_id_not_permitted"
	SessionIDRequiresPrincipalReason = "session_id_requires_principal"
	// ServiceIdentityHTTPOnlyReason refuses include_session_id for a
	// verified service identity, whose session ID is synthetic and never
	// disclosed. The same reason refuses a service identity on an MCP path.
	ServiceIdentityHTTPOnlyReason = "service_identity_http_only"
	// PrincipalOnDenialNotPermittedReason and
	// PrincipalOnDenialRequiresPrincipalReason refuse
	// include_principal_on_denial the same way.
	PrincipalOnDenialNotPermittedReason      = "principal_on_denial_not_permitted"
	PrincipalOnDenialRequiresPrincipalReason = "principal_on_denial_requires_principal"
)

func DecodeStrict(data []byte, maximum int, destination any) error {
	if len(data) == 0 || len(data) > maximum {
		return ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return ErrInvalid
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

// DestinationServiceID resolves the legacy spelling without allowing two audiences.
func (r SignerRequest) DestinationServiceID() string {
	if r.ServiceID != "" {
		return r.ServiceID
	}
	return r.ServiceAlias
}

func (r SignerRequest) validServiceID() bool {
	return !(r.ServiceID != "" && r.ServiceAlias != "") && ValidID(r.DestinationServiceID())
}

func (r SignerRequest) Body(maximum int) ([]byte, error) {
	if r.Version != SignerProtocolVersion || !r.validServiceID() || len(r.Assertion) == 0 || len(r.Assertion) > MaximumCompactBytes {
		return nil, ErrInvalid
	}
	body, err := base64.RawURLEncoding.DecodeString(r.BodyBase64)
	if err != nil || base64.RawURLEncoding.EncodeToString(body) != r.BodyBase64 || len(body) > maximum || len(body) > MaximumBodyBytes {
		return nil, ErrInvalid
	}
	if err := ValidateBinding(RequestBinding{Method: r.Method, PathQuery: r.PathQuery, Headers: r.Headers, BodySHA256: BodyDigest(body), IdempotencyKey: r.IdempotencyKey}); err != nil {
		return nil, err
	}
	return body, nil
}

// Digest supports streamed bodies without sending their bytes through the signer.
// The resource must compare this digest with the bytes it actually receives.
func (r SignerRequest) Digest(maximum int) (string, error) {
	if r.BodySHA256 == "" {
		body, err := r.Body(maximum)
		if err != nil {
			return "", err
		}
		return BodyDigest(body), nil
	}
	if r.BodyBase64 != "" || r.Version != SignerProtocolVersion || !r.validServiceID() || len(r.Assertion) == 0 || len(r.Assertion) > MaximumCompactBytes {
		return "", ErrInvalid
	}
	binding := RequestBinding{Method: r.Method, PathQuery: r.PathQuery, Headers: r.Headers, BodySHA256: r.BodySHA256, IdempotencyKey: r.IdempotencyKey}
	if err := ValidateBinding(binding); err != nil {
		return "", err
	}
	return r.BodySHA256, nil
}

func NewBinding(method, pathQuery string, headers http.Header, body []byte, idempotencyKey string) (RequestBinding, error) {
	selected := make(map[string]string)
	for name, values := range headers {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower != "content-type" && lower != "idempotency-key" {
			continue
		}
		if len(values) != 1 {
			return RequestBinding{}, ErrInvalid
		}
		selected[lower] = strings.TrimSpace(values[0])
	}
	binding := RequestBinding{Method: method, PathQuery: pathQuery, Headers: selected, BodySHA256: BodyDigest(body), IdempotencyKey: idempotencyKey}
	if err := ValidateBinding(binding); err != nil {
		return RequestBinding{}, err
	}
	return binding, nil
}

func ValidateBinding(binding RequestBinding) error {
	if binding.Method == "" || len(binding.Method) > 16 || binding.Method != strings.ToUpper(binding.Method) {
		return ErrInvalid
	}
	for _, character := range binding.Method {
		if character < 'A' || character > 'Z' {
			return ErrInvalid
		}
	}
	if len(binding.PathQuery) == 0 || len(binding.PathQuery) > 4096 || binding.PathQuery[0] != '/' || strings.ContainsAny(binding.PathQuery, "\r\n#") {
		return ErrInvalid
	}
	parsed, err := url.ParseRequestURI(binding.PathQuery)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RequestURI() != binding.PathQuery {
		return ErrInvalid
	}
	if len(binding.Headers) > 8 {
		return ErrInvalid
	}
	for name, value := range binding.Headers {
		if name != strings.ToLower(name) || (name != "content-type" && name != "idempotency-key") || value == "" || len(value) > 512 || strings.TrimSpace(value) != value || strings.ContainsAny(value, "\r\n") {
			return ErrInvalid
		}
	}
	if binding.IdempotencyKey != "" && (len(binding.IdempotencyKey) > 256 || strings.TrimSpace(binding.IdempotencyKey) != binding.IdempotencyKey || strings.ContainsAny(binding.IdempotencyKey, "\r\n")) {
		return ErrInvalid
	}
	headerIdempotencyKey, hasHeaderIdempotencyKey := binding.Headers["idempotency-key"]
	if (binding.IdempotencyKey == "") != !hasHeaderIdempotencyKey || headerIdempotencyKey != binding.IdempotencyKey {
		return ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(binding.BodySHA256)
	if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != binding.BodySHA256 {
		return ErrInvalid
	}
	return nil
}

func CanonicalBinding(binding RequestBinding) ([]byte, error) {
	if err := ValidateBinding(binding); err != nil {
		return nil, err
	}
	// encoding/json sorts string map keys; copy to avoid caller mutation races.
	headers := make(map[string]string, len(binding.Headers))
	keys := make([]string, 0, len(binding.Headers))
	for key := range binding.Headers {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		headers[key] = binding.Headers[key]
	}
	binding.Headers = headers
	return json.Marshal(binding)
}

func BodyDigest(body []byte) string {
	digest := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

func ValidID(value string) bool { return idPattern.MatchString(value) }

// ValidAgentID accepts an ordinary agent ID or the shape of a principal
// issuer's agent ID. Whether an issuer actually signs for it is decided when
// the signature is verified.
func ValidAgentID(value string) bool { return ValidID(value) || principal.IsIssued(value) }

func ValidateLocalClaims(claims LocalAssertionClaims) error {
	if claims.Version != LocalAssertionVersion || claims.Audience != LocalAudience || !ValidAgentID(claims.AgentID) || claims.SessionID == "" || len(claims.SessionID) > 512 || !ValidID(claims.RuntimeID) || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > 600 {
		return ErrInvalid
	}
	return validateApprovalChannel(claims.ApprovalChannel)
}

func ValidateApprovalProofClaims(claims ApprovalProofClaims) error {
	if claims.Version != ApprovalProofVersion || claims.Audience != ApprovalAudience || !ValidAgentID(claims.AgentID) || claims.SessionID == "" || len(claims.SessionID) > 512 || !ValidID(claims.RuntimeID) || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > 600 {
		return ErrInvalid
	}
	return validateApprovalChannel(claims.ApprovalChannel)
}

// validateApprovalChannel accepts an Ikat channel, the operator UI, whose
// only target is "ui", or a configured webhook named by its ID.
func validateApprovalChannel(channel *domain.Channel) error {
	if channel == nil {
		return nil
	}
	switch channel.Adapter {
	case "ikat":
		if channel.Target == "" || len(channel.Target) > 256 || strings.ContainsAny(channel.Target, "\r\n") {
			return ErrInvalid
		}
	case OperatorAdapter:
		if channel.Target != OperatorTarget {
			return ErrInvalid
		}
	case WebhookAdapter:
		if !ValidID(channel.Target) {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

func ValidateAttestationClaims(claims AttestationClaims) error {
	if claims.Version != AttestationVersion || !ValidID(claims.SignerID) || !ValidID(claims.ServiceID) || claims.Assertion == "" || len(claims.Assertion) > MaximumCompactBytes || len(claims.JTI) < 22 || len(claims.JTI) > 128 || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > MaximumAttestationLifetimeSeconds {
		return ErrInvalid
	}
	return ValidateBinding(claims.Request)
}

func ValidateRelayedClaims(claims RelayedAttestationClaims) error {
	if claims.Version != RelayedVersion || !ValidID(claims.RelayID) || !ValidID(claims.ServiceID) || claims.Inbound == "" || len(claims.Inbound) > MaximumCompactBytes || len(claims.JTI) < 22 || len(claims.JTI) > 128 || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > MaximumAttestationLifetimeSeconds {
		return ErrInvalid
	}
	return ValidateBinding(claims.Request)
}

func EqualBinding(left, right RequestBinding) bool {
	leftJSON, leftErr := CanonicalBinding(left)
	rightJSON, rightErr := CanonicalBinding(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func ValidateCapability(capability Capability) error {
	scope := capability.EffectiveScope()
	if capability.Type == "" || len(capability.Type) > 128 || (scope != domain.ScopeAgent && scope != domain.ScopeSession) || len(capability.Payload) == 0 || len(capability.Payload) > 64*1024 {
		return fmt.Errorf("%w: capability", ErrInvalid)
	}
	if capability.AllowAgentFallback && scope != domain.ScopeSession {
		return fmt.Errorf("%w: agent fallback requires session scope", ErrInvalid)
	}
	if capability.AllowFieldSubset && (scope != domain.ScopeSession || capability.Type != "password.read") {
		return fmt.Errorf("%w: field subset requires session-scoped password.read", ErrInvalid)
	}
	if capability.AllowTargetSubset && (capability.AllowFieldSubset || !jsonObject(capability.Payload)) {
		return fmt.Errorf("%w: target subset requires an object payload and no field subset", ErrInvalid)
	}
	return nil
}

// jsonObject reports whether payload is a JSON object, judged by its first
// non-space byte; canonicalization checks the rest.
func jsonObject(payload json.RawMessage) bool {
	trimmed := bytes.TrimLeft(payload, " \t\r\n")
	return len(trimmed) > 0 && trimmed[0] == '{'
}

// AuthenticationVersion separates signature verification from grant decisions.
const AuthenticationVersion = "nebartva.request-authentication.v1"

type AuthenticationRequest struct {
	Version     string         `json:"version"`
	Attestation string         `json:"request_attestation"`
	Observed    RequestBinding `json:"observed_request"`
	// IncludePrincipal asks for the verified principal on success.
	IncludePrincipal bool `json:"include_principal,omitempty"`
	// IncludeSessionID asks for the raw session ID in the principal, as for
	// AuthorizationRequest.
	IncludeSessionID bool `json:"include_session_id,omitempty"`
}

func (AuthenticationRequest) String() string   { return "[REDACTED authentication request]" }
func (AuthenticationRequest) GoString() string { return "[REDACTED authentication request]" }

type AuthenticationResponse struct {
	Version       string `json:"version"`
	Authenticated bool   `json:"authenticated"`
	AgentID       string `json:"agent_id,omitempty"`
	ExpiresAt     *int64 `json:"expires_at,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Retry         bool   `json:"retry"`
	// Principal is present only on success when the request set
	// include_principal.
	Principal *VerifiedPrincipal `json:"principal,omitempty"`
}
