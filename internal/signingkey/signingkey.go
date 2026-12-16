// Package signingkey is the one place that knows which signature algorithms
// Nebartva accepts for agent, principal-issuer and request-signer keys.
//
// ML-DSA-65 (FIPS 204) is the algorithm for every new key: a raw 1952-byte
// public key written as unpadded base64url (2603 characters), JWS alg
// "ML-DSA-65". Ed25519 (JWS alg "EdDSA") is deprecated: it is accepted only
// until existing runtimes migrate, and it will be removed. All Ed25519 code
// lives in legacy_ed25519.go so that removal is one file.
//
// A key's type selects its verifier, and the JWS header alg must name that
// same type: an EdDSA header never verifies against an ML-DSA-65 key and an
// ML-DSA-65 header never verifies against an Ed25519 key.
package signingkey

import (
	"crypto"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
)

const (
	// AlgorithmMLDSA65 is the JWS alg of ML-DSA-65 signatures.
	AlgorithmMLDSA65 = "ML-DSA-65"
	// MLDSA65PublicKeySize and MLDSA65SignatureSize are the raw ML-DSA-65 sizes.
	MLDSA65PublicKeySize = 1952
	MLDSA65SignatureSize = 3309
	// MLDSA65EncodedLength is the length of an unpadded base64url ML-DSA-65
	// public key.
	MLDSA65EncodedLength = 2603
)

// ErrInvalid reports an unusable key. It never carries key material.
var ErrInvalid = errors.New("signing_key_invalid")

// Parse decodes one configured public key: an unpadded base64url raw
// ML-DSA-65 public key, or a deprecated 32-byte Ed25519 key. The result is a
// *mldsa.PublicKey or an ed25519.PublicKey.
func Parse(encoded string) (crypto.PublicKey, error) {
	if encoded == "" || strings.Contains(encoded, "=") {
		return nil, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrInvalid
	}
	if len(raw) == MLDSA65PublicKeySize {
		key, err := mldsa.NewPublicKey(mldsa.MLDSA65(), raw)
		if err != nil {
			return nil, ErrInvalid
		}
		return key, nil
	}
	if key, ok := parseLegacy(raw); ok {
		return key, nil
	}
	return nil, ErrInvalid
}

// Valid reports whether Parse accepts encoded.
func Valid(encoded string) bool {
	_, err := Parse(encoded)
	return err == nil
}

// Encode returns the configured encoding of a supported public key.
func Encode(key crypto.PublicKey) (string, bool) {
	if mlKey, ok := key.(*mldsa.PublicKey); ok && mlKey != nil && mlKey.Parameters() == mldsa.MLDSA65() {
		return base64.RawURLEncoding.EncodeToString(mlKey.Bytes()), true
	}
	if raw, ok := legacyBytes(key); ok {
		return base64.RawURLEncoding.EncodeToString(raw), true
	}
	return "", false
}

// Algorithm returns the JWS alg a public key verifies, or "" for an
// unsupported key.
func Algorithm(key crypto.PublicKey) string {
	if mlKey, ok := key.(*mldsa.PublicKey); ok && mlKey != nil && mlKey.Parameters() == mldsa.MLDSA65() {
		return AlgorithmMLDSA65
	}
	if isLegacy(key) {
		return legacyAlgorithm
	}
	return ""
}

// SignatureSize returns the signature length of a JWS alg, or 0 when the alg
// is not accepted.
func SignatureSize(algorithm string) int {
	switch algorithm {
	case AlgorithmMLDSA65:
		return MLDSA65SignatureSize
	case legacyAlgorithm:
		return legacySignatureSize
	}
	return 0
}

// KeyID is the kid of a public key: "sha256:" and the unpadded base64url
// SHA-256 of the raw ML-DSA-65 public key, the same derivation service
// identities use. A deprecated Ed25519 key keeps its existing kid, the
// SHA-256 of its DER SubjectPublicKeyInfo. Unsupported keys have no kid.
func KeyID(key crypto.PublicKey) string {
	if mlKey, ok := key.(*mldsa.PublicKey); ok && mlKey != nil && mlKey.Parameters() == mldsa.MLDSA65() {
		digest := sha256.Sum256(mlKey.Bytes())
		return "sha256:" + base64.RawURLEncoding.EncodeToString(digest[:])
	}
	if isLegacy(key) {
		return legacyKeyID(key)
	}
	return ""
}

// Verify checks signature over input with key, but only when algorithm, the
// JWS header alg, names the key's own type.
func Verify(key crypto.PublicKey, algorithm string, input, signature []byte) bool {
	if algorithm == "" || Algorithm(key) != algorithm || len(signature) != SignatureSize(algorithm) {
		return false
	}
	if mlKey, ok := key.(*mldsa.PublicKey); ok {
		return mldsa.Verify(mlKey, input, signature, nil) == nil
	}
	return legacyVerify(key, input, signature)
}

// Equal reports whether two supported public keys are the same key.
func Equal(left, right crypto.PublicKey) bool {
	leftEncoded, leftOK := Encode(left)
	rightEncoded, rightOK := Encode(right)
	return leftOK && rightOK && leftEncoded == rightEncoded && Algorithm(left) == Algorithm(right)
}

// SignerAlgorithm returns the JWS alg a private key signs with, or "".
func SignerAlgorithm(signer crypto.Signer) string {
	if signer == nil {
		return ""
	}
	if mlKey, ok := signer.(*mldsa.PrivateKey); ok {
		if mlKey == nil || mlKey.PublicKey().Parameters() != mldsa.MLDSA65() {
			return ""
		}
		return AlgorithmMLDSA65
	}
	if legacySigner(signer) {
		return legacyAlgorithm
	}
	return ""
}

// Sign signs input with a supported private key. ML-DSA-65 signatures are
// hedged (randomized) with an empty context.
func Sign(signer crypto.Signer, input []byte) ([]byte, error) {
	switch SignerAlgorithm(signer) {
	case AlgorithmMLDSA65:
		return signer.Sign(rand.Reader, input, crypto.Hash(0))
	case legacyAlgorithm:
		return legacySign(signer, input)
	}
	return nil, ErrInvalid
}

// SignerKeyID is the kid of a private key's public half.
func SignerKeyID(signer crypto.Signer) string {
	if SignerAlgorithm(signer) == "" {
		return ""
	}
	return KeyID(signer.Public())
}

// GenerateMLDSA65 returns a new ML-DSA-65 private key.
func GenerateMLDSA65() (*mldsa.PrivateKey, error) {
	return mldsa.GenerateKey(mldsa.MLDSA65())
}

// MarshalPrivateKeyPEM encodes an ML-DSA-65 private key as a PKCS #8
// "PRIVATE KEY" PEM block (the 32-byte seed form).
func MarshalPrivateKeyPEM(key *mldsa.PrivateKey) ([]byte, error) {
	if key == nil || key.PublicKey().Parameters() != mldsa.MLDSA65() {
		return nil, ErrInvalid
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, ErrInvalid
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM decodes exactly one PKCS #8 "PRIVATE KEY" PEM block
// holding an ML-DSA-65 key or a deprecated Ed25519 key.
func ParsePrivateKeyPEM(data []byte) (crypto.Signer, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(strings.TrimSpace(string(rest))) != 0 || block.Type != "PRIVATE KEY" {
		return nil, ErrInvalid
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, ErrInvalid
	}
	signer, ok := parsed.(crypto.Signer)
	if !ok || SignerAlgorithm(signer) == "" {
		return nil, ErrInvalid
	}
	return signer, nil
}
