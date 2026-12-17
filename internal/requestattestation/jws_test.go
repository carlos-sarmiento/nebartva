package requestattestation

import (
	"crypto"
	"crypto/ed25519"
	"testing"
	"time"
)

type testAgents map[string]struct {
	enabled bool
	keys    []crypto.PublicKey
}

func (r testAgents) LookupAgentKeys(id string) (bool, []crypto.PublicKey, bool) {
	value, ok := r[id]
	return value.enabled, value.keys, ok
}

type testSigners map[string]SignerRegistration

func (r testSigners) LookupRequestSigner(id string) (SignerRegistration, bool) {
	value, ok := r[id]
	return value, ok
}

func TestStrictLocalAssertionAndRequestAttestation(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(nil)
	oldPublic, oldPrivate, _ := ed25519.GenerateKey(nil)
	newPublic, _, _ := ed25519.GenerateKey(nil)
	agents := testAgents{"agent-a": {enabled: true, keys: []crypto.PublicKey{agentPublic}}}
	localClaims := LocalAssertionClaims{Version: LocalAssertionVersion, AgentID: "agent-a", SessionID: "session-a", RuntimeID: "openclaw-host", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), Audience: LocalAudience}
	assertion, err := SignLocalAssertion(agentPrivate, localClaims)
	if err != nil {
		t.Fatal(err)
	}
	approvalClaims := ApprovalProofClaims{Version: ApprovalProofVersion, AgentID: "agent-a", SessionID: "session-a", RuntimeID: "openclaw-host", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), Audience: ApprovalAudience}
	approvalProof, err := SignApprovalProof(agentPrivate, approvalClaims)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyApprovalProof(approvalProof, agents, now, 5*time.Second); err != nil {
		t.Fatalf("approval proof rejected: %v", err)
	}
	if _, _, err := VerifyApprovalProof(assertion, agents, now, 5*time.Second); err == nil {
		t.Fatal("signer-only assertion accepted as approval proof")
	}
	if _, _, err := VerifyLocalAssertion(approvalProof, agents, now, 5*time.Second); err == nil {
		t.Fatal("authority approval proof accepted as signer assertion")
	}
	binding := RequestBinding{Method: "POST", PathQuery: "/v1/read?format=json", Headers: map[string]string{"content-type": "application/json"}, BodySHA256: BodyDigest([]byte(`{}`))}
	claims := AttestationClaims{Version: AttestationVersion, SignerID: "local", Assertion: assertion, ServiceID: "canary", Request: binding, JTI: "synthetic-correlation-id-0001", IssuedAt: now.Unix(), ExpiresAt: now.Add(45 * time.Second).Unix()}
	token, err := SignAttestation(oldPrivate, KeyID(oldPublic), claims)
	if err != nil {
		t.Fatal(err)
	}
	signers := testSigners{"local": {Enabled: true, Keys: map[string]crypto.PublicKey{KeyID(oldPublic): oldPublic, KeyID(newPublic): newPublic}, AllowedAgents: map[string]bool{"agent-a": true}, AllowedRuntimes: map[string]bool{"openclaw-host": true}}}
	verified, err := VerifyAttestation(token, signers, agents, "canary", now, 5*time.Second)
	if err != nil || verified.Principal.SessionID != "session-a" {
		t.Fatalf("verified=%#v error=%v", verified, err)
	}

	for _, ids := range []map[string]bool{nil, {}, {"other": true}} {
		registration := signers["local"]
		registration.AllowedAgents = ids
		_, err := VerifyAttestation(token, testSigners{"local": registration}, agents, "canary", now, 5*time.Second)
		if (err == nil) != (len(ids) == 0) {
			t.Fatalf("optional agent filter: %v", err)
		}
		if len(ids) == 0 {
			disabled := testAgents{"agent-a": {enabled: false, keys: []crypto.PublicKey{agentPublic}}}
			if _, err := VerifyAttestation(token, testSigners{"local": registration}, disabled, "canary", now, 5*time.Second); err == nil {
				t.Fatal("empty filter accepted disabled identity")
			}
		}
	}
	wrongNestedClaims := claims
	wrongNestedClaims.Assertion = approvalProof
	wrongNestedToken, err := SignAttestation(oldPrivate, KeyID(oldPublic), wrongNestedClaims)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAttestation(wrongNestedToken, signers, agents, "canary", now, 5*time.Second); err == nil {
		t.Fatal("authority approval proof accepted inside a resource attestation")
	}

	tests := []struct {
		name   string
		mutate func() (string, testSigners, testAgents, string, time.Time)
	}{
		{"expired", func() (string, testSigners, testAgents, string, time.Time) {
			return token, signers, agents, "canary", now.Add(time.Minute)
		}},
		{"wrong service", func() (string, testSigners, testAgents, string, time.Time) {
			return token, signers, agents, "other", now
		}},
		{"disabled signer", func() (string, testSigners, testAgents, string, time.Time) {
			changed := signers
			registration := changed["local"]
			registration.Enabled = false
			changed = testSigners{"local": registration}
			return token, changed, agents, "canary", now
		}},
		{"disabled agent", func() (string, testSigners, testAgents, string, time.Time) {
			return token, signers, testAgents{"agent-a": {enabled: false, keys: []crypto.PublicKey{agentPublic}}}, "canary", now
		}},
		{"removed rotated key", func() (string, testSigners, testAgents, string, time.Time) {
			registration := signers["local"]
			registration.Keys = map[string]crypto.PublicKey{KeyID(newPublic): newPublic}
			return token, testSigners{"local": registration}, agents, "canary", now
		}},
		{"bad signature", func() (string, testSigners, testAgents, string, time.Time) {
			replacement := byte('A')
			if token[len(token)-1] == replacement {
				replacement = 'B'
			}
			return token[:len(token)-1] + string(replacement), signers, agents, "canary", now
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate, signerRegistry, agentRegistry, service, clock := test.mutate()
			if _, err := VerifyAttestation(candidate, signerRegistry, agentRegistry, service, clock, 5*time.Second); err == nil {
				t.Fatal("invalid attestation accepted")
			}
		})
	}
}

func TestAssertionRejectsWrongAudienceFutureRuntimeAndUnknownClaims(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	publicKey, privateKey, _ := ed25519.GenerateKey(nil)
	registry := testAgents{"agent-a": {enabled: true, keys: []crypto.PublicKey{publicKey}}}
	base := LocalAssertionClaims{Version: LocalAssertionVersion, AgentID: "agent-a", SessionID: "session", RuntimeID: "runtime", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: LocalAudience}
	for _, mutate := range []func(*LocalAssertionClaims){
		func(value *LocalAssertionClaims) { value.Audience = "remote" },
		func(value *LocalAssertionClaims) {
			value.IssuedAt = now.Add(time.Minute).Unix()
			value.ExpiresAt = now.Add(2 * time.Minute).Unix()
		},
		func(value *LocalAssertionClaims) { value.RuntimeID = "INVALID" },
	} {
		claims := base
		mutate(&claims)
		token, _ := sign(privateKey, KeyID(publicKey), LocalAssertionType, claims)
		if _, _, err := VerifyLocalAssertion(token, registry, now, 5*time.Second); err == nil {
			t.Fatal("invalid assertion accepted")
		}
	}
	header := protectedHeader{Algorithm: "EdDSA", KeyID: KeyID(publicKey), Type: LocalAssertionType}
	token, _ := sign(privateKey, header.KeyID, header.Type, map[string]any{"version": LocalAssertionVersion, "agent_id": "agent-a", "session_id": "session", "runtime_id": "runtime", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "aud": LocalAudience, "extra": true})
	if _, _, err := VerifyLocalAssertion(token, registry, now, 5*time.Second); err == nil {
		t.Fatal("unknown claim accepted")
	}
}

func TestBindingDetectsBodyPathQueryAndHeaderMutation(t *testing.T) {
	original := RequestBinding{Method: "POST", PathQuery: "/v1/read?x=1", Headers: map[string]string{"content-type": "application/json"}, BodySHA256: BodyDigest([]byte(`{}`))}
	mutations := []RequestBinding{
		{Method: "POST", PathQuery: "/v1/read?x=2", Headers: original.Headers, BodySHA256: original.BodySHA256},
		{Method: "POST", PathQuery: original.PathQuery, Headers: map[string]string{"content-type": "text/plain"}, BodySHA256: original.BodySHA256},
		{Method: "POST", PathQuery: original.PathQuery, Headers: original.Headers, BodySHA256: BodyDigest([]byte(`{"x":1}`))},
	}
	for _, mutation := range mutations {
		if EqualBinding(original, mutation) {
			t.Fatal("mutated binding matched")
		}
	}
}
