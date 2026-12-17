package identity

import (
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

type registry map[string]Agent

func (r registry) LookupAgent(id string) (Agent, bool) {
	agent, ok := r[id]
	return agent, ok
}

func TestVerifyExactThreeFieldToken(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_787_880_000, 0)
	token, err := Sign(private, Claims{AgentID: "agent-a", SessionID: "session-a", IssuedAt: now.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	verifier := Verifier{
		Registry:       registry{"agent-a": {Enabled: true, Keys: []crypto.PublicKey{public}}},
		FingerprintKey: []byte(strings.Repeat("k", 32)),
		MaxAge:         time.Hour,
		FutureSkew:     30 * time.Second,
		Now:            func() time.Time { return now.Add(10 * time.Minute) },
	}
	principal, err := verifier.Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if principal.AgentID != "agent-a" || principal.SessionFingerprint == "" || strings.Contains(principal.SessionFingerprint, "session-a") {
		t.Fatalf("unsafe or incorrect principal: %#v", principal)
	}

	segments := strings.Split(token, ".")
	badPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"agent_id":"agent-a","session_id":"session-a","iat":1787880000,"aud":"nope"}`))
	bad := segments[0] + "." + badPayload + "." + segments[2]
	if _, err := verifier.Verify(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("additional claim error = %v", err)
	}
}

func TestVerifyRejectsOldAndDisabledTokens(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0)
	token, _ := Sign(private, Claims{AgentID: "agent-a", SessionID: "session-a", IssuedAt: now.Add(-time.Hour - time.Second).Unix()})
	verifier := Verifier{Registry: registry{"agent-a": {Enabled: true, Keys: []crypto.PublicKey{public}}}, FingerprintKey: []byte(strings.Repeat("k", 32)), MaxAge: time.Hour, FutureSkew: 30 * time.Second, Now: func() time.Time { return now }}
	if _, err := verifier.Verify(token); !errors.Is(err, ErrTooOld) {
		t.Fatalf("old token error = %v", err)
	}
	verifier.Registry = registry{"agent-a": {Enabled: false, Keys: []crypto.PublicKey{public}}}
	token, _ = Sign(private, Claims{AgentID: "agent-a", SessionID: "session-a", IssuedAt: now.Unix()})
	if _, err := verifier.Verify(token); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled token error = %v", err)
	}
}

func FuzzVerifyNeverPanics(f *testing.F) {
	public, _, _ := ed25519.GenerateKey(nil)
	verifier := Verifier{Registry: registry{"agent-a": {Enabled: true, Keys: []crypto.PublicKey{public}}}, FingerprintKey: []byte(strings.Repeat("k", 32)), MaxAge: time.Hour, FutureSkew: 30 * time.Second}
	f.Add("not-a-token")
	f.Fuzz(func(t *testing.T, token string) {
		_, _ = verifier.Verify(token)
	})
}
