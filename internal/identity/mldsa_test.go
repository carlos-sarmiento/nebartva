package identity

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestVerifyMLDSA65Token signs a legacy V1 token with an ML-DSA-65 key and
// checks that the header alg is bound to the key type.
func TestVerifyMLDSA65Token(t *testing.T) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	legacyPublic, legacyPrivate, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0)
	token, err := Sign(private, Claims{AgentID: "agent-a", SessionID: "session-a", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65"}`))+".") || len(token) > maxTokenBytes {
		t.Fatalf("token header or length %d", len(token))
	}
	verifier := Verifier{
		Registry:       registry{"agent-a": {Enabled: true, Keys: []crypto.PublicKey{legacyPublic, private.PublicKey()}}},
		FingerprintKey: []byte(strings.Repeat("k", 32)),
		MaxAge:         time.Hour,
		FutureSkew:     30 * time.Second,
		Now:            func() time.Time { return now },
	}
	if _, err := verifier.Verify(token); err != nil {
		t.Fatalf("ML-DSA-65 token rejected: %v", err)
	}
	legacy, err := Sign(legacyPrivate, Claims{AgentID: "agent-a", SessionID: "session-a", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.Verify(legacy); err != nil {
		t.Fatalf("deprecated Ed25519 token rejected: %v", err)
	}

	// Swapping the header alg never verifies: the signature length and the
	// key type both have to match the alg.
	segments := strings.Split(token, ".")
	edHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA"}`))
	if _, err := verifier.Verify(edHeader + "." + segments[1] + "." + segments[2]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ML-DSA-65 signature under EdDSA header: %v", err)
	}
	legacySegments := strings.Split(legacy, ".")
	mlHeader := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65"}`))
	if _, err := verifier.Verify(mlHeader + "." + legacySegments[1] + "." + legacySegments[2]); !errors.Is(err, ErrInvalid) {
		t.Fatalf("Ed25519 signature under ML-DSA-65 header: %v", err)
	}
	onlyLegacy := verifier
	onlyLegacy.Registry = registry{"agent-a": {Enabled: true, Keys: []crypto.PublicKey{legacyPublic}}}
	if _, err := onlyLegacy.Verify(token); !errors.Is(err, ErrInvalid) {
		t.Fatalf("ML-DSA-65 token accepted by an Ed25519-only agent: %v", err)
	}
	other, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	if _, err := Sign(other, Claims{AgentID: "agent-a", SessionID: "s", IssuedAt: now.Unix()}); err == nil {
		t.Fatal("ML-DSA-44 key signed a token")
	}
}
