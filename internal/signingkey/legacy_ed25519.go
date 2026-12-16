package signingkey

// Deprecated Ed25519 support. Ed25519 is accepted only until existing
// runtimes migrate; it will be removed. Deleting this file and its call
// sites in signingkey.go removes it everywhere: no other Nebartva package
// verifies, parses, or signs with Ed25519 itself.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
)

const (
	legacyAlgorithm     = "EdDSA"
	legacySignatureSize = ed25519.SignatureSize
)

// AlgorithmEdDSA is the JWS alg of deprecated Ed25519 signatures.
const AlgorithmEdDSA = legacyAlgorithm

func parseLegacy(raw []byte) (crypto.PublicKey, bool) {
	if len(raw) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed25519.PublicKey(append([]byte(nil), raw...)), true
}

func isLegacy(key crypto.PublicKey) bool {
	edKey, ok := key.(ed25519.PublicKey)
	return ok && len(edKey) == ed25519.PublicKeySize
}

func legacyBytes(key crypto.PublicKey) ([]byte, bool) {
	if !isLegacy(key) {
		return nil, false
	}
	return key.(ed25519.PublicKey), true
}

func legacyKeyID(key crypto.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(key.(ed25519.PublicKey))
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(der)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
}

func legacyVerify(key crypto.PublicKey, input, signature []byte) bool {
	return isLegacy(key) && ed25519.Verify(key.(ed25519.PublicKey), input, signature)
}

func legacySigner(signer crypto.Signer) bool {
	key, ok := signer.(ed25519.PrivateKey)
	return ok && len(key) == ed25519.PrivateKeySize
}

func legacySign(signer crypto.Signer, input []byte) ([]byte, error) {
	return ed25519.Sign(signer.(ed25519.PrivateKey), input), nil
}
