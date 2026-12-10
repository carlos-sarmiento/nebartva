// Package principal resolves agent IDs that a configured principal issuer
// signs for instead of a registered agent key.
//
// An issued agent ID is an issuer prefix ("<id>.") followed by a suffix of 1
// to 64 characters of [a-z0-9-]. Ordinary agent IDs never contain a dot, so
// the two namespaces cannot collide.
package principal

import (
	"crypto/ed25519"
	"regexp"
	"strings"
)

var (
	prefixPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}\.$`)
	suffixPattern = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
)

// ValidPrefix reports whether prefix is a valid issuer agent_id_prefix: an
// identifier followed by exactly one trailing dot.
func ValidPrefix(prefix string) bool { return prefixPattern.MatchString(prefix) }

// IsIssued reports whether agentID has the shape of an issuer principal,
// whether or not any issuer is configured for its prefix. Such an ID is never
// looked up in the agent registry.
func IsIssued(agentID string) bool {
	dot := strings.IndexByte(agentID, '.')
	return dot >= 0 && ValidPrefix(agentID[:dot+1]) && suffixPattern.MatchString(agentID[dot+1:])
}

// Issuer is one configured principal issuer.
type Issuer struct {
	ID        string
	Enabled   bool
	Prefix    string
	RuntimeID string
	Keys      []ed25519.PublicKey
}

// Issuers is the configured issuer registry. It is built once at startup and
// never mutated, so it is safe for concurrent use.
type Issuers []Issuer

// Match returns the issuer whose prefix agentID starts with. matched is true
// whenever a configured prefix matches, even if the issuer is disabled or the
// suffix is invalid; ok is true only when the issuer may sign for agentID.
// Callers must never fall back to the agent registry when matched is true.
func (issuers Issuers) Match(agentID string) (issuer Issuer, matched, ok bool) {
	for _, candidate := range issuers {
		if strings.HasPrefix(agentID, candidate.Prefix) {
			valid := candidate.Enabled && len(candidate.Keys) > 0 && suffixPattern.MatchString(agentID[len(candidate.Prefix):])
			return candidate, true, valid
		}
	}
	return Issuer{}, false, false
}
