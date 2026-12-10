package domain

import (
	"encoding/json"
	"errors"
	"time"
)

type Scope string

const (
	ScopeSession Scope = "session"
	ScopeAgent   Scope = "agent"
)

const MaxFiniteTTLSeconds int64 = 365 * 24 * 60 * 60

// AuthorityServiceID is the reserved audience of attestations addressed to
// the authority itself. No service may be registered under it.
const AuthorityServiceID = "nebartva"

// ManagementServiceID is a separate resource service, never the grant MCP audience.
const ManagementServiceID = "nebartva-manage"

type Channel struct {
	Adapter string `json:"adapter"`
	Target  string `json:"target"`
}

type Option struct {
	Label      string `json:"label,omitempty"`
	Scope      Scope  `json:"scope"`
	Standing   bool   `json:"standing"`
	TTLSeconds *int64 `json:"ttl_seconds,omitempty"`
}

func (o Option) Validate() error {
	if o.Scope != ScopeSession && o.Scope != ScopeAgent {
		return errors.New("scope_invalid")
	}
	if o.Standing {
		if o.TTLSeconds != nil || o.Scope != ScopeAgent {
			return errors.New("duration_invalid")
		}
		return nil
	}
	if o.TTLSeconds == nil || *o.TTLSeconds <= 0 || *o.TTLSeconds > MaxFiniteTTLSeconds {
		return errors.New("duration_invalid")
	}
	return nil
}

type GrantRequestInput struct {
	Purpose    string          `json:"purpose"`
	ServiceID  string          `json:"service,omitempty"`
	Type       string          `json:"type"`
	Payload    json.RawMessage `json:"payload"`
	Scope      Scope           `json:"scope"`
	Standing   *bool           `json:"standing,omitempty"`
	TTLSeconds *int64          `json:"ttl_seconds,omitempty"`
	// RequestExpiresAt is an optional RFC3339 deadline the caller may attach
	// to shorten the pending-request window; it can never extend the
	// configured default.
	RequestExpiresAt string `json:"request_expires_at,omitempty"`
}

func (i GrantRequestInput) RequestedOption() (Option, error) {
	option := Option{Scope: i.Scope, TTLSeconds: i.TTLSeconds}
	if i.Standing != nil {
		option.Standing = *i.Standing
	} else if i.TTLSeconds == nil {
		return Option{}, errors.New("duration_invalid")
	}
	if err := option.Validate(); err != nil {
		return Option{}, err
	}
	return option, nil
}

// GrantStatus is the owning resource service's view of one grant. Expiry and
// revocation instants are unix seconds; a nil ExpiresAt is a standing grant.
type GrantStatus struct {
	GrantID   string `json:"grant_id"`
	Active    bool   `json:"active"`
	ExpiresAt *int64 `json:"expires_at"`
	RevokedAt *int64 `json:"revoked_at"`
}

// GrantRevocationNotification is the body pushed to every service's derived
// revocation callback, {callback_origin}/.well-known/nebartva/revocations.
type GrantRevocationNotification struct {
	GrantID   string `json:"grant_id"`
	RevokedAt int64  `json:"revoked_at"`
	Reason    string `json:"reason"`
}

type ValidationRequest struct {
	AgentID            string          `json:"agent_id"`
	SessionFingerprint string          `json:"session_fingerprint"`
	Type               string          `json:"type"`
	Payload            json.RawMessage `json:"payload"`
	Requested          Option          `json:"requested"`
}

type ValidationResponse struct {
	Valid            bool            `json:"valid"`
	RejectionCode    string          `json:"rejection_code,omitempty"`
	MaxTTLSeconds    int64           `json:"max_ttl_seconds,omitempty"`
	CanonicalType    string          `json:"canonical_type"`
	CanonicalPayload json.RawMessage `json:"canonical_payload"`
	AdditionalData   json.RawMessage `json:"additional_data,omitempty"`
	RequestedOption  Option          `json:"requested_option"`
	ApprovalOptions  []Option        `json:"approval_options"`
	Display          Display         `json:"display"`
}

type Display struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

type Service struct {
	ID             string
	DisplayName    string
	Enabled        bool
	CallbackOrigin string
	// ExposeSessionID lets the service ask for the raw session ID in a
	// verified principal (include_session_id). Default false.
	ExposeSessionID bool
	// ExposePrincipalOnDenial lets a relay service ask for the verified
	// principal on denials too (include_principal_on_denial). Default false.
	ExposePrincipalOnDenial bool
	// ListAgents lets the service read the registered agent IDs through
	// GET /v1/agents. Default false.
	ListAgents bool
}

type Request struct {
	ID      string
	AgentID string
	// OwnerKind is "agent" or "service" (a service identity).
	OwnerKind          string
	SessionFingerprint string
	ServiceID          string
	ServiceDisplayName string
	Origin             string
	Channel            Channel
	Purpose            string
	RawType            string
	RawPayload         json.RawMessage
	Requested          Option
	CanonicalType      string
	CanonicalPayload   json.RawMessage
	Validation         ValidationResponse
	Status             string
	NotificationState  string
	MessageReference   string
	CreatedAt          time.Time
	ExpiresAt          *time.Time
}

type Grant struct {
	ID                 string          `json:"id"`
	RequestID          string          `json:"request_id"`
	AgentID            string          `json:"agent_id"`
	SessionFingerprint string          `json:"session_fingerprint,omitempty"`
	ServiceID          string          `json:"service_id"`
	Scope              Scope           `json:"scope"`
	CanonicalType      string          `json:"canonical_type"`
	CanonicalPayload   json.RawMessage `json:"canonical_payload"`
	Display            Display         `json:"display"`
	StartsAt           time.Time       `json:"starts_at"`
	ExpiresAt          *time.Time      `json:"expires_at"`
	Approver           string          `json:"approver"`
	RevokedAt          *time.Time      `json:"revoked_at,omitempty"`
	RevokedBy          string          `json:"revoked_by,omitempty"`
	RevokeReason       string          `json:"revoke_reason,omitempty"`
}

type GrantReleaseRequest struct {
	ID                 string
	GrantID            string
	AgentID            string
	ServiceID          string
	ServiceDisplayName string
	CanonicalType      string
	Display            Display
	Channel            Channel
	RequestedBy        string
	Status             string
	NotificationState  string
	MessageReference   string
	CreatedAt          time.Time
}

// ResponseDetailCoverage is the only accepted value of the optional
// response_detail request field. Without it, authorization answers keep the
// original V1 field set exactly, so strict decoders in deployed services keep
// working; with it, covered_by, standing, and overridden are added.
const ResponseDetailCoverage = "coverage"

// OverrideLease is how long an operator standing override of a time-limited
// request is reported to session checks: a lease that rolls forward from the
// moment of every check, so it never lapses while the grant stays active.
const OverrideLease = 24 * time.Hour

// AuthorizationResult is one online decision. Scope is the scope of the grant
// that matched ("session" for an override lease) and a nil ExpiresAt means
// standing access. The coverage pointers are populated by the store for every
// decision and stripped by WithDetail unless the caller opted in.
type AuthorizationResult struct {
	Allowed    bool       `json:"allowed"`
	GrantID    string     `json:"grant_id,omitempty"`
	Scope      Scope      `json:"scope,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at"`
	Reason     string     `json:"reason,omitempty"`
	CoveredBy  *Scope     `json:"covered_by,omitempty"`
	Standing   *bool      `json:"standing,omitempty"`
	Overridden *bool      `json:"overridden,omitempty"`
}

// WithDetail renders the decision for the wire. Without the coverage opt-in it
// removes every coverage field, leaving the original V1 field set. With it,
// standing and overridden are always present and covered_by accompanies an
// allow.
func (r AuthorizationResult) WithDetail(coverage bool) AuthorizationResult {
	if !coverage {
		r.CoveredBy, r.Standing, r.Overridden = nil, nil, nil
		return r
	}
	standing, overridden := false, false
	if r.Standing != nil {
		standing = *r.Standing
	} else if r.Allowed {
		standing = r.ExpiresAt == nil
	}
	if r.Overridden != nil {
		overridden = *r.Overridden
	}
	r.Standing, r.Overridden = &standing, &overridden
	if !r.Allowed {
		r.CoveredBy = nil
	} else if r.CoveredBy == nil && r.Scope != "" {
		scope := r.Scope
		r.CoveredBy = &scope
	}
	return r
}

// ValidResponseDetail reports whether a response_detail request value is
// supported. Empty means the default V1 field set.
func ValidResponseDetail(value string) bool {
	return value == "" || value == ResponseDetailCoverage
}
