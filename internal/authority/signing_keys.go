package authority

import (
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

// SigningKeys uses the same live registry and issuer precedence as the
// authority's assertion verifier. It never exports private keys or credentials.
func (a *Authority) SigningKeys(agentID string) requestattestation.SigningKeys {
	keys, runtimeID, matched, enabled := a.principals.LookupPrincipalIssuer(agentID)
	if !matched {
		var found bool
		enabled, keys, found = a.principals.LookupAgentKeys(agentID)
		enabled = enabled && found && requestattestation.ValidID(agentID)
	}
	result := requestattestation.SigningKeys{Enabled: enabled, RuntimeID: runtimeID, PublicKeys: []string{}}
	if enabled {
		for _, key := range keys {
			if encoded, ok := signingkey.Encode(key); ok {
				result.PublicKeys = append(result.PublicKeys, encoded)
			}
		}
	}
	return result
}

func (a *Authority) AuthenticateSigningKeysProof(token, pathQuery string) error {
	return requestattestation.VerifySigningKeysProof(token, a, strings.TrimRight(a.cfg().Server.PublicOrigin, "/"), pathQuery, a.now(), a.cfg().AttestationFutureClockSkew())
}
