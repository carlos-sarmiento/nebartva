package nebartvaresource

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
)

// Validation answer limits the authority enforces.
const (
	MaximumFiniteTTLSeconds   int64 = 365 * 24 * 60 * 60
	MaximumApprovalOptions          = 8
	maximumValidationBody           = 64 * 1024
	maximumCanonicalTypeBytes       = 128
	maximumTitleBytes               = 160
	maximumSummaryBytes             = 1000
	maximumLabelBytes               = 80
)

// Rejection codes a validation answer may carry.
const (
	RejectRequestInvalid      = "request_invalid"
	RejectScopeUnsupported    = "scope_unsupported"
	RejectStandingUnsupported = "standing_unsupported"
	RejectCapabilityInvalid   = "capability_invalid"
	RejectTTLOutOfRange       = "ttl_out_of_range"
)

// Grant scopes.
const (
	ScopeSession = "session"
	ScopeAgent   = "agent"
)

// GrantOption is a grant option: standing (agent scope, no TTL) or finite with
// TTLSeconds from 1 to 31536000.
type GrantOption struct {
	Scope      string `json:"scope"`
	Standing   bool   `json:"standing"`
	TTLSeconds *int64 `json:"ttl_seconds,omitempty"`
}

// StandingOption is standing agent access.
func StandingOption() GrantOption { return GrantOption{Scope: ScopeAgent, Standing: true} }

// FiniteOption is a finite grant of ttlSeconds at scope.
func FiniteOption(scope string, ttlSeconds int64) GrantOption {
	return GrantOption{Scope: scope, TTLSeconds: &ttlSeconds}
}

// Valid reports whether the authority accepts the option.
func (o GrantOption) Valid() bool {
	if o.Scope != ScopeSession && o.Scope != ScopeAgent {
		return false
	}
	if o.Standing {
		return o.TTLSeconds == nil && o.Scope == ScopeAgent
	}
	return o.TTLSeconds != nil && *o.TTLSeconds > 0 && *o.TTLSeconds <= MaximumFiniteTTLSeconds
}

func (o GrantOption) key() string {
	if o.TTLSeconds == nil {
		return fmt.Sprintf("%s|%t|-", o.Scope, o.Standing)
	}
	return fmt.Sprintf("%s|%t|%d", o.Scope, o.Standing, *o.TTLSeconds)
}

// Equal reports whether two options grant the same thing.
func (o GrantOption) Equal(other GrantOption) bool { return o.key() == other.key() }

// ApprovalOption is an alternative the approver may choose instead of the
// requested option.
type ApprovalOption struct {
	// Label is 1 to 80 bytes.
	Label string `json:"label"`
	GrantOption
}

// ValidationRequest is the authority's validation callback body, decoded
// strictly.
type ValidationRequest struct {
	AgentID            string
	SessionFingerprint string
	Type               string
	Payload            json.RawMessage
	Requested          GrantOption
}

// Display is the approval card text.
type Display struct {
	// Title is 1 to 160 bytes; Summary is 1 to 1000 bytes.
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

// Acceptance is a valid grant request in canonical form.
type Acceptance struct {
	// CanonicalType is 1 to 128 bytes.
	CanonicalType string
	// CanonicalPayload is any JSON-encodable value or a json.RawMessage.
	CanonicalPayload any
	Display          Display
	// ApprovalOptions are at most 8 alternatives, each distinct from the
	// requested option and from each other.
	ApprovalOptions []ApprovalOption
	// AdditionalData is optional JSON shown to the approver.
	AdditionalData any
}

// Rejection refuses a grant request. Code is empty for a bare
// {"valid": false} or one of the Reject constants; only RejectTTLOutOfRange
// carries MaxTTLSeconds, and it requires it.
type Rejection struct {
	Code          string
	MaxTTLSeconds int64
}

// ValidationResult is exactly one of Accept and Reject.
type ValidationResult struct {
	Accept *Acceptance
	Reject *Rejection
}

// Accept builds an accepting result.
func Accept(acceptance Acceptance) ValidationResult { return ValidationResult{Accept: &acceptance} }

// Reject builds a rejection with code ("" for a bare rejection).
func Reject(code string) ValidationResult { return ValidationResult{Reject: &Rejection{Code: code}} }

// RejectTTL rejects a TTL above maxTTLSeconds.
func RejectTTL(maxTTLSeconds int64) ValidationResult {
	return ValidationResult{Reject: &Rejection{Code: RejectTTLOutOfRange, MaxTTLSeconds: maxTTLSeconds}}
}

// ValidationPolicy decides a validation request. It may consult live state;
// an error answers 503 so the grant request fails as service unavailable
// rather than as an invalid capability.
type ValidationPolicy func(ctx context.Context, request ValidationRequest) (ValidationResult, error)

type wireAcceptance struct {
	Valid            bool             `json:"valid"`
	CanonicalType    string           `json:"canonical_type"`
	CanonicalPayload json.RawMessage  `json:"canonical_payload"`
	AdditionalData   json.RawMessage  `json:"additional_data,omitempty"`
	RequestedOption  GrantOption      `json:"requested_option"`
	ApprovalOptions  []ApprovalOption `json:"approval_options"`
	Display          Display          `json:"display"`
}

type wireRejection struct {
	Valid         bool   `json:"valid"`
	RejectionCode string `json:"rejection_code,omitempty"`
	MaxTTLSeconds int64  `json:"max_ttl_seconds,omitempty"`
}

func invalidAnswer(detail string) error {
	return newError(http.StatusInternalServerError, CategoryValidationResponseInvalid, detail)
}

// BuildValidationResponse turns a policy result into the wire answer for the
// request's option. It refuses, with validation_response_invalid (500),
// anything the authority would reject, so a policy bug surfaces at the
// service instead of as validation_invalid at approval time.
func BuildValidationResponse(requested GrantOption, result ValidationResult) ([]byte, error) {
	if (result.Accept == nil) == (result.Reject == nil) {
		return nil, invalidAnswer("a validation result is exactly one of accept and reject")
	}
	if result.Reject != nil {
		return buildRejection(*result.Reject)
	}
	accept := result.Accept
	if !requested.Valid() {
		return nil, invalidAnswer("the requested option is invalid")
	}
	if len(accept.CanonicalType) == 0 || len(accept.CanonicalType) > maximumCanonicalTypeBytes {
		return nil, invalidAnswer("canonical_type must be 1 to 128 bytes")
	}
	if len(accept.Display.Title) == 0 || len(accept.Display.Title) > maximumTitleBytes {
		return nil, invalidAnswer("display.title must be 1 to 160 bytes")
	}
	if len(accept.Display.Summary) == 0 || len(accept.Display.Summary) > maximumSummaryBytes {
		return nil, invalidAnswer("display.summary must be 1 to 1000 bytes")
	}
	payload, err := strictPayload(accept.CanonicalPayload)
	if err != nil || payload == nil {
		return nil, invalidAnswer("canonical_payload must be strict JSON")
	}
	var additional json.RawMessage
	if accept.AdditionalData != nil {
		additional, err = strictPayload(accept.AdditionalData)
		if err != nil {
			return nil, invalidAnswer("additional_data must be strict JSON")
		}
	}
	if len(accept.ApprovalOptions) > MaximumApprovalOptions {
		return nil, invalidAnswer("at most 8 approval options are accepted")
	}
	seen := map[string]bool{requested.key(): true}
	options := make([]ApprovalOption, 0, len(accept.ApprovalOptions))
	for _, option := range accept.ApprovalOptions {
		if len(option.Label) == 0 || len(option.Label) > maximumLabelBytes {
			return nil, invalidAnswer("an approval option label must be 1 to 80 bytes")
		}
		if !option.GrantOption.Valid() {
			return nil, invalidAnswer("an approval option is standing only at agent scope without a TTL, or finite with ttl_seconds from 1 to 31536000")
		}
		if seen[option.key()] {
			return nil, invalidAnswer("approval options must differ from the requested option and from each other")
		}
		seen[option.key()] = true
		options = append(options, option)
	}
	return marshalJSON(wireAcceptance{
		Valid:            true,
		CanonicalType:    accept.CanonicalType,
		CanonicalPayload: payload,
		AdditionalData:   additional,
		RequestedOption:  requested,
		ApprovalOptions:  options,
		Display:          accept.Display,
	})
}

func buildRejection(rejection Rejection) ([]byte, error) {
	switch rejection.Code {
	case "", RejectRequestInvalid, RejectScopeUnsupported, RejectStandingUnsupported, RejectCapabilityInvalid:
		if rejection.MaxTTLSeconds != 0 {
			return nil, invalidAnswer("only ttl_out_of_range carries max_ttl_seconds")
		}
	case RejectTTLOutOfRange:
		if rejection.MaxTTLSeconds < 1 || rejection.MaxTTLSeconds > MaximumFiniteTTLSeconds {
			return nil, invalidAnswer("ttl_out_of_range requires max_ttl_seconds from 1 to 31536000")
		}
	default:
		return nil, invalidAnswer("unknown rejection code")
	}
	return marshalJSON(wireRejection{Valid: false, RejectionCode: rejection.Code, MaxTTLSeconds: rejection.MaxTTLSeconds})
}

// strictPayload encodes value and returns nil for JSON null.
func strictPayload(value any) (json.RawMessage, error) {
	data, err := marshalJSON(value)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeStrict(data)
	if err != nil {
		return nil, err
	}
	if decoded == nil {
		return nil, nil
	}
	return data, nil
}

var malformedRejection = []byte(`{"valid":false,"rejection_code":"request_invalid"}`)

// ValidationHandler serves POST /.well-known/nebartva/validate. Order:
// method POST (else 405 method_not_allowed), callback credential (401,
// before the body is read), body at most 64 KiB (413 request_too_large), the
// strict decode ([DecodeValidationRequest]; a malformed body is answered
// {"valid": false, "rejection_code": "request_invalid"} before the policy
// runs), the policy (503 validation_unavailable when it fails), then the
// answer builder (500 validation_response_invalid when it refuses the
// policy's answer).
func ValidationHandler(config *Config, policy ValidationPolicy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeCategory(w, http.StatusMethodNotAllowed, CategoryMethodNotAllowed)
			return
		}
		if err := CheckCallback(config, r.Header); err != nil {
			writeCategory(w, http.StatusUnauthorized, CategoryCallbackUnauthorized)
			return
		}
		body, tooLarge, err := readLimited(r, maximumValidationBody)
		if tooLarge {
			writeCategory(w, http.StatusRequestEntityTooLarge, CategoryRequestTooLarge)
			return
		}
		if err != nil {
			writeCategory(w, http.StatusBadRequest, CategoryRequestIncomplete)
			return
		}
		request, ok := DecodeValidationRequest(body)
		if !ok {
			writeJSON(w, http.StatusOK, malformedRejection)
			return
		}
		result, err := policy(r.Context(), request)
		if err != nil {
			writeCategory(w, http.StatusServiceUnavailable, CategoryValidationUnavailable)
			return
		}
		answer, err := BuildValidationResponse(request.Requested, result)
		if err != nil {
			writeCategory(w, http.StatusInternalServerError, CategoryValidationResponseInvalid)
			return
		}
		writeJSON(w, http.StatusOK, answer)
	})
}

// DecodeValidationRequest strictly decodes a validation callback body: one
// JSON object with exactly the five members, a valid agent ID, a non-empty
// session fingerprint and type, and a valid requested option with only
// scope, standing, and ttl_seconds.
func DecodeValidationRequest(body []byte) (ValidationRequest, bool) {
	value, err := decodeStrict(body)
	if err != nil {
		return ValidationRequest{}, false
	}
	object, ok := value.(map[string]any)
	if !ok || len(object) != 5 {
		return ValidationRequest{}, false
	}
	agent, _ := object["agent_id"].(string)
	fingerprint, _ := object["session_fingerprint"].(string)
	kind, _ := object["type"].(string)
	_, hasPayload := object["payload"]
	requested, ok := decodeOption(object["requested"])
	if !ok || !ValidAgentID(agent) || fingerprint == "" || kind == "" || !hasPayload {
		return ValidationRequest{}, false
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return ValidationRequest{}, false
	}
	return ValidationRequest{AgentID: agent, SessionFingerprint: fingerprint, Type: kind, Payload: raw["payload"], Requested: requested}, true
}

func decodeOption(value any) (GrantOption, bool) {
	object, ok := value.(map[string]any)
	if !ok {
		return GrantOption{}, false
	}
	for key := range object {
		if key != "scope" && key != "standing" && key != "ttl_seconds" {
			return GrantOption{}, false
		}
	}
	scope, _ := object["scope"].(string)
	standing, ok := object["standing"].(bool)
	if !ok {
		return GrantOption{}, false
	}
	option := GrantOption{Scope: scope, Standing: standing}
	if raw, present := object["ttl_seconds"]; present {
		ttl, ok := jsonInteger(raw)
		if !ok {
			return GrantOption{}, false
		}
		option.TTLSeconds = &ttl
	}
	return option, option.Valid()
}
