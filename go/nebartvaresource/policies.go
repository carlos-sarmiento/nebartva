package nebartvaresource

import (
	"context"
	"errors"
	"fmt"
	"reflect"
)

// StandingRule says whether a grant type may be standing.
type StandingRule int

const (
	// StandingForbidden accepts only finite grants; a standing request is
	// rejected with standing_unsupported.
	StandingForbidden StandingRule = iota
	// StandingAllowed accepts standing and finite grants.
	StandingAllowed
	// StandingRequired accepts only standing grants; a finite request is
	// request_invalid, because no rejection code means "standing only".
	StandingRequired
)

// GrantPolicy is one row of a [GrantTablePolicy]. [GrantTablePolicy]
// refuses invalid rows with an error.
type GrantPolicy struct {
	// Payload is the exact payload the type accepts, compared as decoded
	// JSON, when Canonicalize is nil.
	Payload any
	// Canonicalize returns the canonical payload of a request, a rejection,
	// or neither (capability_invalid). It may consult live state through
	// ctx; an error is a policy failure (503 validation_unavailable).
	Canonicalize func(ctx context.Context, request ValidationRequest) (canonical any, rejection *Rejection, err error)
	// CanonicalType defaults to the requested type; at most 128 bytes.
	CanonicalType string
	// Title and Summary are the static display text; Describe, when set,
	// derives the display from the request and the canonical payload instead.
	Title    string
	Summary  string
	Describe func(request ValidationRequest, canonical any) Display
	// Scopes are the accepted scopes; nil accepts both, and an empty non-nil
	// list is refused.
	Scopes []string
	// Standing says whether the grant may be standing. StandingRequired is
	// StandingAllowed without finite grants; it may not set MaxTTLSeconds.
	Standing StandingRule
	// MaxTTLSeconds (1 to [MaximumFiniteTTLSeconds]) offers finite grants up
	// to that many seconds; 0 offers none, and a finite request is then
	// request_invalid.
	MaxTTLSeconds int64
	// MinTTLSeconds, when positive (1 to MaxTTLSeconds), refuses shorter
	// finite requests with ttl_out_of_range and MaxTTLSeconds, the
	// authority's only TTL code.
	MinTTLSeconds int64
	// ApprovalOptions are at most 8 distinct presets, each satisfying the
	// row's scope, standing, and TTL rules; the one equal to the requested
	// option is not offered.
	ApprovalOptions []ApprovalOption
	// AdditionalData, when set, derives additional_data from the request and
	// the canonical payload.
	AdditionalData func(request ValidationRequest, canonical any) any
}

func (p GrantPolicy) scopeAllowed(scope string) bool {
	if p.Scopes == nil {
		return scope == ScopeSession || scope == ScopeAgent
	}
	for _, allowed := range p.Scopes {
		if scope == allowed {
			return true
		}
	}
	return false
}

func (p GrantPolicy) standingAllowed() bool { return p.Standing != StandingForbidden }

// ttlAllowed reports whether a finite TTL is within the row's bounds.
func (p GrantPolicy) ttlAllowed(ttl int64) bool {
	minimum := p.MinTTLSeconds
	if minimum <= 0 {
		minimum = 1
	}
	return p.MaxTTLSeconds > 0 && ttl <= p.MaxTTLSeconds && ttl >= minimum
}

// accepts reports whether option fits the row's scope, standing, and TTL rules.
func (p GrantPolicy) accepts(option GrantOption) bool {
	if !option.Valid() || !p.scopeAllowed(option.Scope) {
		return false
	}
	if option.Standing {
		return p.standingAllowed()
	}
	return p.ttlAllowed(*option.TTLSeconds)
}

func (p GrantPolicy) check() error {
	if p.Scopes != nil {
		if len(p.Scopes) == 0 {
			return errors.New("scopes is nil (both) or a non-empty list of session and agent")
		}
		for _, scope := range p.Scopes {
			if scope != ScopeSession && scope != ScopeAgent {
				return errors.New("scopes holds only session and agent")
			}
		}
	}
	if p.Standing < StandingForbidden || p.Standing > StandingRequired {
		return errors.New("standing is a StandingRule")
	}
	if p.MaxTTLSeconds < 0 || p.MaxTTLSeconds > MaximumFiniteTTLSeconds {
		return fmt.Errorf("MaxTTLSeconds is 1 to %d, or 0 for none", MaximumFiniteTTLSeconds)
	}
	if p.MinTTLSeconds < 0 || (p.MinTTLSeconds > 0 && (p.MaxTTLSeconds == 0 || p.MinTTLSeconds > p.MaxTTLSeconds)) {
		return errors.New("MinTTLSeconds is 1 to MaxTTLSeconds, or 0 for none")
	}
	if p.Standing == StandingRequired && p.MaxTTLSeconds > 0 {
		return errors.New("StandingRequired offers no finite grant; leave MaxTTLSeconds 0")
	}
	if !p.standingAllowed() && p.MaxTTLSeconds == 0 {
		return errors.New("the row accepts no grant: allow standing or set MaxTTLSeconds")
	}
	if len(p.CanonicalType) > maximumTypeBytes {
		return errors.New("CanonicalType is at most 128 bytes")
	}
	if p.Describe == nil && (p.Title == "" || p.Summary == "") {
		return errors.New("Title and Summary are required unless Describe is set")
	}
	if p.Canonicalize == nil {
		if payload, err := strictPayload(p.Payload); err != nil || payload == nil {
			return errors.New("Payload must encode as strict JSON when Canonicalize is nil")
		}
	}
	if len(p.ApprovalOptions) > MaximumApprovalOptions {
		return errors.New("at most 8 approval options")
	}
	seen := map[string]bool{}
	for _, preset := range p.ApprovalOptions {
		if len(preset.Label) == 0 || len(preset.Label) > maximumLabelBytes || !p.accepts(preset.GrantOption) {
			return errors.New("every approval option is valid and satisfies the row's rules")
		}
		if seen[preset.key()] {
			return errors.New("approval options are distinct")
		}
		seen[preset.key()] = true
	}
	return nil
}

// GrantTablePolicy validates requests against a finite table keyed by grant
// type. Checks run in order: unknown type and payload (capability_invalid),
// scope (scope_unsupported), standing (standing_unsupported), then finite
// rules (request_invalid without MaxTTLSeconds, else ttl_out_of_range with
// MaxTTLSeconds). An invalid table is an error.
func GrantTablePolicy(table map[string]GrantPolicy) (ValidationPolicy, error) {
	if len(table) == 0 {
		return nil, errors.New("nebartva: a grant table needs at least one entry")
	}
	for grantType, row := range table {
		if err := row.check(); err != nil {
			return nil, fmt.Errorf("nebartva: grant policy %s: %w", grantType, err)
		}
	}
	rows := make(map[string]GrantPolicy, len(table))
	for grantType, row := range table {
		rows[grantType] = row
	}
	return func(ctx context.Context, request ValidationRequest) (ValidationResult, error) {
		row, ok := rows[request.Type]
		if !ok {
			return Reject(RejectCapabilityInvalid), nil
		}
		var canonical any
		if row.Canonicalize != nil {
			value, rejection, err := row.Canonicalize(ctx, request)
			if err != nil {
				return ValidationResult{}, err
			}
			if rejection != nil {
				return ValidationResult{Reject: rejection}, nil
			}
			if value == nil {
				return Reject(RejectCapabilityInvalid), nil
			}
			canonical = value
		} else {
			requested, err := decodeStrict(request.Payload)
			expected, expectedErr := strictPayload(row.Payload)
			if err != nil || expectedErr != nil || expected == nil {
				return Reject(RejectCapabilityInvalid), nil
			}
			wanted, _ := decodeStrict(expected)
			if !reflect.DeepEqual(requested, wanted) {
				return Reject(RejectCapabilityInvalid), nil
			}
			canonical = row.Payload
		}
		option := request.Requested
		if !row.scopeAllowed(option.Scope) {
			return Reject(RejectScopeUnsupported), nil
		}
		if option.Standing {
			if !row.standingAllowed() {
				return Reject(RejectStandingUnsupported), nil
			}
		} else if row.MaxTTLSeconds == 0 {
			// A finite request for a standing-only type.
			return Reject(RejectRequestInvalid), nil
		} else if !row.ttlAllowed(*option.TTLSeconds) {
			return RejectTTL(row.MaxTTLSeconds), nil
		}
		display := Display{Title: row.Title, Summary: row.Summary}
		if row.Describe != nil {
			display = row.Describe(request, canonical)
		}
		canonicalType := row.CanonicalType
		if canonicalType == "" {
			canonicalType = request.Type
		}
		var presets []ApprovalOption
		for _, preset := range row.ApprovalOptions {
			if preset.key() != option.key() {
				presets = append(presets, preset)
			}
		}
		acceptance := Acceptance{CanonicalType: canonicalType, CanonicalPayload: canonical, Display: display, ApprovalOptions: presets}
		if row.AdditionalData != nil {
			acceptance.AdditionalData = row.AdditionalData(request, canonical)
		}
		return Accept(acceptance), nil
	}, nil
}

// StandingAccessPolicy is the standard standing validator: it accepts only
// <service_id>.access with payload {resource: <service_id>} requested as
// standing agent access, with no approval options, the given summary, and
// title (empty selects "<service_id> access"). Other requests get rejection
// codes: another type or payload is capability_invalid, session scope is
// scope_unsupported, and a finite agent request is request_invalid. An
// invalid service ID or an empty summary is an error.
func StandingAccessPolicy(serviceID, title, summary string) (ValidationPolicy, error) {
	if !serviceIDPattern.MatchString(serviceID) {
		return nil, errors.New("nebartva: the service ID must match [a-z0-9][a-z0-9_-]{0,63}")
	}
	if summary == "" {
		return nil, errors.New("nebartva: the standing-access summary is required")
	}
	if title == "" {
		title = serviceID + " access"
	}
	return GrantTablePolicy(map[string]GrantPolicy{
		serviceID + ".access": {
			Payload:  map[string]string{"resource": serviceID},
			Title:    title,
			Summary:  summary,
			Scopes:   []string{ScopeAgent},
			Standing: StandingRequired,
		},
	})
}
