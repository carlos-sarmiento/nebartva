package requestattestation

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func mustMLDSA(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// swapAlg rewrites a token's header alg, keeping kid and typ.
func swapAlg(t *testing.T, token, algorithm string) string {
	t.Helper()
	parts := strings.Split(token, ".")
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header protectedHeader
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	header.Algorithm = algorithm
	encoded, _ := json.Marshal(header)
	return base64.RawURLEncoding.EncodeToString(encoded) + "." + parts[1] + "." + parts[2]
}

// TestMLDSA65EndToEnd signs every token kind with ML-DSA-65 keys, verifies
// them, and checks that no token verifies under the other algorithm.
func TestMLDSA65EndToEnd(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	agentKey, signerKey, relayKey := mustMLDSA(t), mustMLDSA(t), mustMLDSA(t)
	legacyPublic, legacyPrivate, _ := ed25519.GenerateKey(nil)
	agents := testAgents{"agent-a": {enabled: true, keys: []crypto.PublicKey{legacyPublic, agentKey.PublicKey()}}}
	local := LocalAssertionClaims{Version: LocalAssertionVersion, AgentID: "agent-a", SessionID: "session-a", RuntimeID: "agent-runtime", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), Audience: LocalAudience}
	assertion, err := SignLocalAssertion(agentKey, local)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyLocalAssertion(assertion, agents, now, 5*time.Second); err != nil {
		t.Fatalf("ML-DSA-65 local assertion rejected: %v", err)
	}
	approval := ApprovalProofClaims{Version: ApprovalProofVersion, AgentID: "agent-a", SessionID: "session-a", RuntimeID: "agent-runtime", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), Audience: ApprovalAudience}
	proof, err := SignApprovalProof(agentKey, approval)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyApprovalProof(proof, agents, now, 5*time.Second); err != nil {
		t.Fatalf("ML-DSA-65 approval proof rejected: %v", err)
	}
	legacyAssertion, err := SignLocalAssertion(legacyPrivate, local)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyLocalAssertion(legacyAssertion, agents, now, 5*time.Second); err != nil {
		t.Fatalf("deprecated Ed25519 assertion rejected: %v", err)
	}
	if _, _, err := VerifyLocalAssertion(swapAlg(t, assertion, "EdDSA"), agents, now, 5*time.Second); err == nil {
		t.Fatal("ML-DSA-65 assertion accepted under an EdDSA header")
	}
	if _, _, err := VerifyLocalAssertion(swapAlg(t, legacyAssertion, "ML-DSA-65"), agents, now, 5*time.Second); err == nil {
		t.Fatal("Ed25519 assertion accepted under an ML-DSA-65 header")
	}

	binding := RequestBinding{Method: "POST", PathQuery: "/mcp", Headers: map[string]string{"content-type": "application/json"}, BodySHA256: BodyDigest([]byte(`{}`))}
	claims := AttestationClaims{Version: AttestationVersion, SignerID: "local", Assertion: assertion, ServiceID: "canary", Request: binding, JTI: "synthetic-correlation-id-0001", IssuedAt: now.Unix(), ExpiresAt: now.Add(45 * time.Second).Unix()}
	token, err := SignAttestation(signerKey, KeyID(signerKey.PublicKey()), claims)
	if err != nil {
		t.Fatal(err)
	}
	if len(token) > MaximumCompactBytes {
		t.Fatalf("attestation %d bytes exceeds %d", len(token), MaximumCompactBytes)
	}
	signers := testSigners{"local": {Enabled: true, Keys: map[string]crypto.PublicKey{KeyID(signerKey.PublicKey()): signerKey.PublicKey()}, AllowedAgents: map[string]bool{"agent-a": true}, AllowedRuntimes: map[string]bool{"agent-runtime": true}}}
	if _, err := VerifyAttestation(token, signers, agents, "canary", now, 5*time.Second); err != nil {
		t.Fatalf("ML-DSA-65 attestation rejected: %v", err)
	}
	if _, err := VerifyAttestation(swapAlg(t, token, "EdDSA"), signers, agents, "canary", now, 5*time.Second); err == nil {
		t.Fatal("ML-DSA-65 attestation accepted under an EdDSA header")
	}

	relayed := RelayedAttestationClaims{Version: RelayedVersion, RelayID: "relay", Inbound: token, ServiceID: "store", Request: binding, JTI: "synthetic-relayed-id-00001", IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix()}
	relayedToken, err := SignRelayedAttestation(relayKey, relayed)
	if err != nil {
		t.Fatalf("relayed sign: %v", err)
	}
	if len(relayedToken) > MaximumRelayedCompactBytes {
		t.Fatalf("relayed attestation %d bytes exceeds %d", len(relayedToken), MaximumRelayedCompactBytes)
	}

	proofToken, err := SignSigningKeysProof(signerKey, "local", "https://nebartva.example.test", "/v1/signing-keys/agent-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySigningKeysProof(proofToken, signers, "https://nebartva.example.test", "/v1/signing-keys/agent-a", now, 5*time.Second); err != nil {
		t.Fatalf("ML-DSA-65 signing-keys proof rejected: %v", err)
	}
	if err := VerifySigningKeysProof(swapAlg(t, proofToken, "EdDSA"), signers, "https://nebartva.example.test", "/v1/signing-keys/agent-a", now, 5*time.Second); err == nil {
		t.Fatal("signing-keys proof accepted under an EdDSA header")
	}
}
