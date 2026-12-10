package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"sync/atomic"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/principal"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// principalRegistry resolves who may sign for an agent ID: a configured
// principal issuer for IDs under its prefix, otherwise the agent registry.
// An issuer-shaped ID that no issuer claims resolves to nothing.
type principalRegistry struct {
	agents *store.Store
	// issuers is shared by every copy of the registry and swapped whole when
	// the operator policy changes.
	issuers *atomic.Pointer[principal.Issuers]
}

func (r principalRegistry) list() principal.Issuers {
	if current := r.issuers.Load(); current != nil {
		return *current
	}
	return nil
}

func newPrincipalIssuers(cfg *config.Config) principal.Issuers {
	issuers := make(principal.Issuers, 0, len(cfg.PrincipalIssuers))
	for _, item := range cfg.PrincipalIssuers {
		issuer := principal.Issuer{ID: item.ID, Enabled: item.Enabled, Prefix: item.AgentIDPrefix, RuntimeID: item.RuntimeID}
		for _, encoded := range item.PublicKeys {
			decoded, err := base64.RawURLEncoding.DecodeString(encoded)
			if err == nil && len(decoded) == ed25519.PublicKeySize {
				issuer.Keys = append(issuer.Keys, ed25519.PublicKey(decoded))
			}
		}
		issuers = append(issuers, issuer)
	}
	return issuers
}

func (r principalRegistry) LookupAgentKeys(agentID string) (bool, []ed25519.PublicKey, bool) {
	return r.agents.LookupAgentKeys(agentID)
}

func (r principalRegistry) LookupPrincipalIssuer(agentID string) ([]ed25519.PublicKey, string, bool, bool) {
	issuer, matched, ok := r.list().Match(agentID)
	if !matched {
		return nil, "", false, false
	}
	return issuer.Keys, issuer.RuntimeID, true, ok && !r.principalDisabled(agentID)
}

// principalDisabled reports whether the operator disabled this one issuer
// principal. Its keyless agent row carries the switch; a principal without a
// row has never been disabled.
func (r principalRegistry) principalDisabled(agentID string) bool {
	agent, found := r.agents.LookupAgent(agentID)
	return found && !agent.Enabled
}

// LookupAgent serves legacy V1 Agent-Session tokens, which carry no kid or
// runtime: every key of the matching issuer is tried, as for agents.
func (r principalRegistry) LookupAgent(agentID string) (identity.Agent, bool) {
	issuer, matched, ok := r.list().Match(agentID)
	if matched {
		if !ok {
			// A disabled issuer reports agent_disabled; an invalid suffix or an
			// issuer without keys is simply unknown.
			if !issuer.Enabled {
				return identity.Agent{Enabled: false}, true
			}
			return identity.Agent{}, false
		}
		return identity.Agent{Enabled: !r.principalDisabled(agentID), Keys: issuer.Keys}, true
	}
	if principal.IsIssued(agentID) {
		return identity.Agent{}, false
	}
	return r.agents.LookupAgent(agentID)
}

// isIssuedPrincipal reports whether agentID belongs to a configured issuer.
// Such principals have no agent registration of their own.
func (r principalRegistry) isIssuedPrincipal(agentID string) bool {
	_, _, ok := r.list().Match(agentID)
	return ok
}
