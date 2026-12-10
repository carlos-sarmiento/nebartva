package nebartvaresource

import (
	"regexp"
	"strings"
)

var (
	// A registered agent ID, or a principal issuer's prefix, a dot, and a
	// suffix, for example ilekun.clover-laptop.
	agentIDPattern   = regexp.MustCompile(`^(?:[a-z0-9][a-z0-9_-]{0,63}|[a-z0-9][a-z0-9_-]{0,62}\.[a-z0-9-]{1,64})$`)
	runtimeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
)

// MaxSessionIDBytes is the longest raw session ID.
const MaxSessionIDBytes = 512

// Principal is the identity the authority verified for a request. For a
// relayed attestation it is the inbound principal and RelayID names the
// relay. SessionFingerprint is the keyed fingerprint validation callbacks
// also receive. SessionID is the raw session ID (the inbound session for a
// relayed attestation), set only with [WithSessionID], which the service's
// registration must permit.
type Principal struct {
	AgentID            string `json:"agent_id"`
	RuntimeID          string `json:"runtime_id"`
	SessionFingerprint string `json:"session_fingerprint"`
	RelayID            string `json:"relay_id,omitempty"`
	SessionID          string `json:"session_id,omitempty"`
}

// ServiceIdentityPrefix starts the agent ID of every Nebartva service
// identity, for example service.binder.
const ServiceIdentityPrefix = "service."

// IsServiceIdentityID reports whether id names a Nebartva service identity.
// A service identity calls a service's HTTP API; it is refused on MCP paths.
func IsServiceIdentityID(id string) bool { return strings.HasPrefix(id, ServiceIdentityPrefix) }

// ValidAgentID reports whether id is a registered agent ID or an issuer
// agent ID (prefix.suffix).
func ValidAgentID(id string) bool { return agentIDPattern.MatchString(id) }

// ParsePrincipal validates a principal from its JSON encoding. data is the
// principal value itself; nil (an absent principal), null, a non-object,
// unknown members (including a session_id), or any invalid field is a
// principal_invalid [*Error].
func ParsePrincipal(data []byte) (Principal, error) {
	return parsePrincipal(data, false)
}

// ParsePrincipalWithSessionID validates the principal of an answer to a
// request made [WithSessionID]: as [ParsePrincipal], plus a required
// session_id, a non-empty string of at most [MaxSessionIDBytes] bytes.
func ParsePrincipalWithSessionID(data []byte) (Principal, error) {
	return parsePrincipal(data, true)
}

func parsePrincipal(data []byte, includeSessionID bool) (Principal, error) {
	if data == nil {
		return Principal{}, newError(0, CategoryPrincipalInvalid, "principal is absent")
	}
	value, err := decodeStrict(data)
	if err != nil {
		return Principal{}, newError(0, CategoryPrincipalInvalid, "principal is not strict JSON")
	}
	return principalFrom(value, includeSessionID)
}

func principalFrom(value any, includeSessionID bool) (Principal, error) {
	invalid := newError(0, CategoryPrincipalInvalid, "principal is invalid")
	object, ok := value.(map[string]any)
	if !ok {
		return Principal{}, invalid
	}
	for key := range object {
		switch key {
		case "agent_id", "runtime_id", "session_fingerprint", "relay_id":
		case "session_id":
			if !includeSessionID {
				return Principal{}, invalid
			}
		default:
			return Principal{}, invalid
		}
	}
	agent, ok := object["agent_id"].(string)
	if !ok || !ValidAgentID(agent) {
		return Principal{}, invalid
	}
	runtime, ok := object["runtime_id"].(string)
	if !ok || !runtimeIDPattern.MatchString(runtime) {
		return Principal{}, invalid
	}
	fingerprint, ok := object["session_fingerprint"].(string)
	if !ok || fingerprint == "" {
		return Principal{}, invalid
	}
	principal := Principal{AgentID: agent, RuntimeID: runtime, SessionFingerprint: fingerprint}
	if relay, present := object["relay_id"]; present {
		text, ok := relay.(string)
		if !ok {
			return Principal{}, invalid
		}
		principal.RelayID = text
	}
	if includeSessionID {
		session, ok := object["session_id"].(string)
		if !ok || session == "" || len(session) > MaxSessionIDBytes {
			return Principal{}, invalid
		}
		principal.SessionID = session
	}
	return principal, nil
}
