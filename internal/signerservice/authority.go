package signerservice

import (
	"crypto/ed25519"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func (s *Service) verifyAssertion(assertion string, now time.Time) (requestattestation.LocalAssertionClaims, string, error) {
	// Decode only to choose a registry lookup. No claim is trusted until the
	// complete assertion is verified below against the authority's keys.
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 || len(assertion) > requestattestation.MaximumCompactBytes {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims requestattestation.LocalAssertionClaims
	if err != nil || requestattestation.DecodeStrict(payload, requestattestation.MaximumCompactBytes, &claims) != nil || requestattestation.ValidateLocalClaims(claims) != nil {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	request, err := http.NewRequest(http.MethodGet, strings.TrimRight(s.config.AuthorityURL, "/")+"/v1/signing-keys/"+url.PathEscape(claims.AgentID), nil)
	if err != nil {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	proof, err := requestattestation.SignSigningKeysProof(s.privateKey, s.config.SignerID, strings.TrimRight(s.config.AuthorityURL, "/"), request.URL.RequestURI(), now)
	if err != nil {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	request.Header.Set("Authorization", requestattestation.SigningKeysProofScheme+proof)
	response, err := s.http.Do(request)
	if err != nil {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 128*1024+1))
	var material requestattestation.SigningKeys
	if err != nil || response.StatusCode != http.StatusOK || requestattestation.DecodeStrict(data, 128*1024, &material) != nil || !material.Enabled || len(material.PublicKeys) == 0 {
		return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
	}
	registry := resolvedSigningKeys{AgentID: claims.AgentID, RuntimeID: material.RuntimeID}
	for _, encoded := range material.PublicKeys {
		key, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != encoded {
			return requestattestation.LocalAssertionClaims{}, "", requestattestation.ErrInvalid
		}
		registry.Keys = append(registry.Keys, ed25519.PublicKey(key))
	}
	return requestattestation.VerifyLocalAssertion(assertion, registry, now, s.config.FutureClockSkew.Std())
}

// resolvedSigningKeys adapts one authority response for assertion verification.
type resolvedSigningKeys struct {
	AgentID   string
	Keys      []ed25519.PublicKey
	RuntimeID string
}

func (r resolvedSigningKeys) LookupAgentKeys(id string) (bool, []ed25519.PublicKey, bool) {
	return id == r.AgentID, r.Keys, id == r.AgentID && r.RuntimeID == ""
}

func (r resolvedSigningKeys) LookupPrincipalIssuer(id string) ([]ed25519.PublicKey, string, bool, bool) {
	return r.Keys, r.RuntimeID, r.RuntimeID != "", id == r.AgentID && r.RuntimeID != ""
}
