package nebartvaresource

import (
	"errors"
	"net/http"
)

// Error categories. Status and category are the contract; messages are not.
const (
	CategoryAttestationRequired       = "attestation_required"
	CategoryHeadersInvalid            = "headers_invalid"
	CategoryIdentityInvalid           = "identity_invalid"
	CategoryReplayDetected            = "replay_detected"
	CategoryGrantRequired             = "grant_required"
	CategoryAuthorityUnavailable      = "authority_unavailable"
	CategoryRequestTooLarge           = "request_too_large"
	CategoryRequestIncomplete         = "request_incomplete"
	CategoryRequestInvalid            = "request_invalid"
	CategoryGrantNotFound             = "grant_not_found"
	CategoryBodyDigestMismatch        = "body_digest_mismatch"
	CategoryMethodNotAllowed          = "method_not_allowed"
	CategoryValidationUnavailable     = "validation_unavailable"
	CategoryRevocationUnavailable     = "revocation_unavailable"
	CategoryCallbackUnauthorized      = "callback_unauthorized"
	CategoryRevocationInvalid         = "revocation_invalid"
	CategoryRevocationTooLarge        = "revocation_too_large"
	CategoryValidationResponseInvalid = "validation_response_invalid"
	CategoryConfigInvalid             = "config_invalid"
	CategoryPrincipalInvalid          = "principal_invalid"
	CategoryDurationInvalid           = "duration_invalid"
	// CategorySessionIDNotPermitted (500): the service asked for the raw
	// session ID and its registration does not permit it.
	CategorySessionIDNotPermitted = "session_id_not_permitted"
	// CategoryPrincipalOnDenialNotPermitted (500): the service asked for the
	// principal on denials and is not a relay whose registration permits it.
	CategoryPrincipalOnDenialNotPermitted = "principal_on_denial_not_permitted"
	// CategoryServiceIdentityHTTPOnly (403): a Nebartva service identity
	// called an MCP path, or asked for the raw session ID it cannot have. MCP
	// is for agents, and a service identity has no session; it uses the
	// service's HTTP API.
	CategoryServiceIdentityHTTPOnly = "service_identity_http_only"
)

// Local reasons a decision policy gives when it refuses an authority allow.
// They appear in [Error.Reason] of a 403 so an agent can request the grant
// the route needs.
const (
	ReasonSessionScopeRequired = "session_scope_required"
	ReasonRemainingTTLExceeded = "remaining_ttl_exceeded"
	ReasonStandingRefused      = "standing_refused"
)

// Error is a request, callback, or configuration failure. It never contains
// tokens, attestations, request bodies, or authority response bodies.
type Error struct {
	// Status is the HTTP status to answer with; 0 where no HTTP response
	// applies (configuration, principal, duration, attestation reading).
	Status int
	// Category is one of the Category constants.
	Category string
	// Reason is the authority's denial reason on a 403 from the authority,
	// or one of the Reason constants when a decision policy refused an allow.
	Reason string
	// ServiceID and Capability name the grant a 403 needed, so the denial
	// can tell the agent exactly what to request.
	ServiceID  string
	Capability *Capability
	// Principal is the verified principal of an authority denial, set only
	// when the call used [WithPrincipalOnDenial] and the authority returned
	// one. Renderers never include it.
	Principal *Principal
	detail    string
}

func (e *Error) Error() string {
	message := "nebartva: " + e.Category
	if e.Reason != "" {
		message += " (" + e.Reason + ")"
	}
	if e.detail != "" {
		message += ": " + e.detail
	}
	return message
}

// Is matches another *Error of the same category (and status, when the target
// sets one), so errors.Is(err, ErrGrantNotFound) works on fresh values.
func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && other.Category == e.Category && (other.Status == 0 || other.Status == e.Status)
}

func newError(status int, category, detail string) *Error {
	return &Error{Status: status, Category: category, detail: detail}
}

// serviceIdentityHTTPOnly refuses a service identity on an MCP path.
func serviceIdentityHTTPOnly() *Error {
	return newError(http.StatusForbidden, CategoryServiceIdentityHTTPOnly, "a service identity calls the service's HTTP API, not MCP")
}

func unavailable(detail string) *Error {
	return newError(http.StatusServiceUnavailable, CategoryAuthorityUnavailable, detail)
}

func headersInvalid(detail string) *Error {
	return newError(http.StatusUnauthorized, CategoryHeadersInvalid, detail)
}

func configInvalid(detail string) *Error {
	return newError(0, CategoryConfigInvalid, detail)
}

// AsError returns the [*Error] in err's chain, if any.
func AsError(err error) (*Error, bool) {
	var target *Error
	if errors.As(err, &target) {
		return target, true
	}
	return nil, false
}

// ErrGrantNotFound matches (with errors.Is) the grant_not_found (404) error
// [Authorizer.GrantStatus] returns when the authority reports that the calling
// service owns no grant with that ID.
var ErrGrantNotFound error = &Error{Status: http.StatusNotFound, Category: CategoryGrantNotFound}
