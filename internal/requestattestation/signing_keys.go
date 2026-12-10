package requestattestation

import (
	"crypto/ed25519"
	"time"
)

// SigningKeys is public verification material, resolved from the live identity
// registry. Issuer principals carry the runtime their issuer may assert.
type SigningKeys struct {
	Enabled    bool     `json:"enabled"`
	PublicKeys []string `json:"public_keys"`
	RuntimeID  string   `json:"runtime_id"`
}

// SigningKeysProofScheme authenticates only identity-key reads with a registered
// request signer's existing key. It is never an agent or resource credential.
const SigningKeysProofScheme = "NebartvaSigner "
const signingKeysProofType = "nebartva.signing-keys-proof.v1+jws"

type SigningKeysProof struct {
	SignerID  string `json:"signer_id"`
	Audience  string `json:"aud"`
	Method    string `json:"method"`
	PathQuery string `json:"path_query"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

func SignSigningKeysProof(key ed25519.PrivateKey, signerID, audience, pathQuery string, now time.Time) (string, error) {
	claims := SigningKeysProof{SignerID: signerID, Audience: audience, Method: "GET", PathQuery: pathQuery, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix()}
	return sign(key, KeyID(key.Public().(ed25519.PublicKey)), signingKeysProofType, claims)
}

// VerifySigningKeysProof grants only a bounded read of this exact key URL.
// Repeating that read within the proof's lifetime has no authorization effect.
func VerifySigningKeysProof(token string, registry SignerRegistry, audience, pathQuery string, now time.Time, skew time.Duration) error {
	header, payload, input, signature, err := decode(token, signingKeysProofType, MaximumCompactBytes)
	var claims SigningKeysProof
	if err != nil || strictCanonical(payload, &claims) != nil || !ValidID(claims.SignerID) || audience == "" || claims.Audience != audience || claims.Method != "GET" || claims.PathQuery != pathQuery || claims.IssuedAt <= 0 || claims.ExpiresAt <= claims.IssuedAt || claims.ExpiresAt-claims.IssuedAt > 30 || claims.IssuedAt > now.Add(skew).Unix() || claims.ExpiresAt <= now.Unix() {
		return ErrInvalid
	}
	signer, found := registry.LookupRequestSigner(claims.SignerID)
	key := signer.Keys[header.KeyID]
	if !found || !signer.Enabled || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, input, signature) {
		return ErrInvalid
	}
	return nil
}
