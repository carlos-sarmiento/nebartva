package requestattestation

import (
	"crypto"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

type testIssuers struct {
	testAgents
	prefix  string
	runtime string
	keys    []crypto.PublicKey
	enabled bool
}

func (r testIssuers) LookupPrincipalIssuer(agentID string) ([]crypto.PublicKey, string, bool, bool) {
	if !strings.HasPrefix(agentID, r.prefix) {
		return nil, "", false, false
	}
	return r.keys, r.runtime, true, r.enabled
}

func TestApprovalChannelAcceptsOnlyIkatOperatorUIAndWebhook(t *testing.T) {
	for _, test := range []struct {
		channel *domain.Channel
		valid   bool
	}{
		{nil, true},
		{&domain.Channel{Adapter: "ikat", Target: "channel"}, true},
		{&domain.Channel{Adapter: "operator", Target: "ui"}, true},
		{&domain.Channel{Adapter: "operator", Target: "UI"}, false},
		{&domain.Channel{Adapter: "operator", Target: ""}, false},
		{&domain.Channel{Adapter: "operator", Target: "channel"}, false},
		{&domain.Channel{Adapter: "ikat", Target: ""}, false},
		{&domain.Channel{Adapter: "slack", Target: "ui"}, false},
		{&domain.Channel{Adapter: "webhook", Target: "pager"}, true},
		{&domain.Channel{Adapter: "webhook", Target: "team-alerts_2"}, true},
		{&domain.Channel{Adapter: "webhook", Target: ""}, false},
		{&domain.Channel{Adapter: "webhook", Target: "Pager"}, false},
		{&domain.Channel{Adapter: "webhook", Target: "-pager"}, false},
		{&domain.Channel{Adapter: "webhook", Target: "https://hooks.example.test/x"}, false},
		{&domain.Channel{Adapter: "webhook", Target: strings.Repeat("a", 65)}, false},
	} {
		if got := validateApprovalChannel(test.channel) == nil; got != test.valid {
			t.Fatalf("channel %#v valid=%v", test.channel, got)
		}
	}
}

func TestValidAgentIDAcceptsIssuerShape(t *testing.T) {
	for value, valid := range map[string]bool{
		"agent-a":                           true,
		"ilekun.dev-laptop":                 true,
		"ilekun." + strings.Repeat("a", 64): true,
		"ilekun." + strings.Repeat("a", 65): false,
		"ilekun.":                           false,
		".claude":                           false,
		"ilekun.dev_laptop":                 false,
		"ilekun.a.b":                        false,
		"Ilekun.claude":                     false,
	} {
		if ValidAgentID(value) != valid {
			t.Fatalf("ValidAgentID(%q) != %v", value, valid)
		}
	}
}

func TestIssuerPrincipalsNeverFallBackToAgents(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	issuerPublic, issuerPrivate, _ := ed25519.GenerateKey(nil)
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(nil)
	agents := testAgents{"agent-a": {enabled: true, keys: []crypto.PublicKey{agentPublic}}, "ilekun.claude": {enabled: true, keys: []crypto.PublicKey{agentPublic}}}
	registry := testIssuers{testAgents: agents, prefix: "ilekun.", runtime: "ilekun", keys: []crypto.PublicKey{issuerPublic}, enabled: true}
	claims := LocalAssertionClaims{Version: LocalAssertionVersion, AgentID: "ilekun.claude", SessionID: "s", RuntimeID: "ilekun", IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 60, Audience: LocalAudience}
	sign := func(key ed25519.PrivateKey, claims LocalAssertionClaims) string {
		token, err := SignLocalAssertion(key, claims)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	if _, _, err := VerifyLocalAssertion(sign(issuerPrivate, claims), registry, now, 0); err != nil {
		t.Fatalf("issuer assertion rejected: %v", err)
	}
	// A stale agent row for the same ID is never consulted.
	if _, _, err := VerifyLocalAssertion(sign(agentPrivate, claims), registry, now, 0); err == nil {
		t.Fatal("agent key accepted for an issuer principal")
	}
	// A registry without issuer support rejects issuer-shaped IDs outright.
	if _, _, err := VerifyLocalAssertion(sign(agentPrivate, claims), agents, now, 0); err == nil {
		t.Fatal("issuer-shaped ID resolved through the agent registry")
	}
	wrongRuntime := claims
	wrongRuntime.RuntimeID = "agent-runtime"
	if _, _, err := VerifyLocalAssertion(sign(issuerPrivate, wrongRuntime), registry, now, 0); err == nil {
		t.Fatal("issuer asserted another runtime")
	}
	disabled := registry
	disabled.enabled = false
	if _, _, err := VerifyLocalAssertion(sign(issuerPrivate, claims), disabled, now, 0); err == nil {
		t.Fatal("disabled issuer accepted")
	}
	ordinary := claims
	ordinary.AgentID = "agent-a"
	if _, _, err := VerifyLocalAssertion(sign(agentPrivate, ordinary), registry, now, 0); err != nil {
		t.Fatalf("ordinary agent rejected: %v", err)
	}
}

func TestTokenTypeAndPerTypeSizeBounds(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	_, key, _ := ed25519.GenerateKey(nil)
	binding := RequestBinding{Method: "POST", PathQuery: "/mcp", Headers: map[string]string{}, BodySHA256: BodyDigest(nil)}
	relayed, err := SignRelayedAttestation(key, RelayedAttestationClaims{Version: RelayedVersion, RelayID: "ilekun", ServiceID: "inventory", Inbound: "a.b.c", Request: binding, JTI: strings.Repeat("j", 22), IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 30})
	if err != nil {
		t.Fatal(err)
	}
	if tokenType, err := TokenType(relayed); err != nil || tokenType != RelayedType {
		t.Fatalf("type=%q err=%v", tokenType, err)
	}
	for _, bad := range []string{"", " " + relayed, "no-dots", "e30.e30.e30", strings.Repeat("a", MaximumRelayedCompactBytes+1)} {
		if _, err := TokenType(bad); err == nil {
			t.Fatalf("TokenType accepted %q", bad[:min(len(bad), 20)])
		}
	}
	// A v1 attestation keeps its 16 KiB bound even though relayed tokens may
	// reach 32 KiB.
	oversized := strings.Repeat("a", MaximumCompactBytes+1)
	if _, _, _, _, err := decode(oversized, AttestationType, MaximumCompactBytes); err == nil {
		t.Fatal("oversized v1 attestation decoded")
	}
	if _, err := VerifyRelayedAttestation(relayed, testSigners{}, testAgents{}, "inventory", now, 0); err == nil {
		t.Fatal("relay without registration accepted")
	}
	for _, mutate := range []func(*RelayedAttestationClaims){
		func(c *RelayedAttestationClaims) { c.Version = AttestationVersion },
		func(c *RelayedAttestationClaims) { c.RelayID = "relay:ilekun" },
		func(c *RelayedAttestationClaims) { c.Inbound = "" },
		func(c *RelayedAttestationClaims) { c.Inbound = strings.Repeat("a", MaximumCompactBytes+1) },
		func(c *RelayedAttestationClaims) { c.JTI = "short" },
		func(c *RelayedAttestationClaims) { c.ExpiresAt = c.IssuedAt + 61 },
		func(c *RelayedAttestationClaims) { c.Request.BodySHA256 = "" },
	} {
		claims := RelayedAttestationClaims{Version: RelayedVersion, RelayID: "ilekun", ServiceID: "inventory", Inbound: "a.b.c", Request: binding, JTI: strings.Repeat("j", 22), IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 30}
		mutate(&claims)
		if ValidateRelayedClaims(claims) == nil {
			t.Fatalf("invalid relayed claims accepted: %#v", claims.Request)
		}
	}
}
