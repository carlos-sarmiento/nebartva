package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

type targetSubsetFixture struct {
	t       *testing.T
	store   *Store
	service domain.Service
	session identity.Principal
	seeded  int
	checks  int
}

func newTargetSubsetFixture(t *testing.T, now time.Time) *targetSubsetFixture {
	t.Helper()
	persistent, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "ilekun", DisplayName: "Ilekun", Enabled: true, ServiceTokens: []config.Secret{"subset-service-token"}, CallbackOrigin: "https://ilekun.test", ValidationCallbackToken: "subset-callback"}},
	}
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.Service(t.Context(), "ilekun")
	if err != nil {
		t.Fatal(err)
	}
	return &targetSubsetFixture{t: t, store: persistent, service: service, session: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}}
}

// grant approves one request for capabilityType with payload, which must be
// canonical, as option.
func (f *targetSubsetFixture) grant(capabilityType, payload string, option domain.Option, now time.Time) domain.Grant {
	f.t.Helper()
	f.seeded++
	nonce := fmt.Sprintf("subset-nonce-%d", f.seeded)
	raw := []byte(payload)
	validation := domain.ValidationResponse{Valid: true, CanonicalType: capabilityType, CanonicalPayload: raw, RequestedOption: option, Display: domain.Display{Title: "Manage", Summary: "Targets"}}
	standing := option.Standing
	request, _, err := f.store.CreateRequest(f.t.Context(), CreateRequestParams{
		Principal: f.session, Service: f.service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: fmt.Sprintf("subset %d", f.seeded), Type: capabilityType, Payload: raw, Scope: option.Scope, Standing: &standing, TTLSeconds: option.TTLSeconds},
		RawPayload: raw, Requested: option, CanonicalPayload: raw, Validation: validation, DecisionNonce: nonce, Now: now, LifetimeSeconds: 3600,
	})
	if err != nil {
		f.t.Fatal(err)
	}
	_, grant, err := f.store.Decide(f.t.Context(), request.ID, nonce, "approver", option, true, now)
	if err != nil || grant == nil {
		f.t.Fatalf("grant=%#v err=%v", grant, err)
	}
	return *grant
}

func (f *targetSubsetFixture) check(principal identity.Principal, scope domain.Scope, options MatchOptions, capabilityType, payload string, now time.Time) domain.AuthorizationResult {
	f.t.Helper()
	f.checks++
	jti := fmt.Sprintf("subset-check-%d", f.checks)
	result, err := f.store.AuthorizeAttested(f.t.Context(), f.service, principal, "local", jti, "fingerprint-"+jti, scope, options, capabilityType, []byte(payload), "operation", now.Add(time.Minute), now)
	if err != nil {
		f.t.Fatal(err)
	}
	return result.Authorization
}

func TestTargetSubsetCovers(t *testing.T) {
	object := func(payload string) map[string]json.RawMessage {
		value, ok := targetSubsetObject([]byte(payload))
		if !ok {
			t.Fatalf("not an object: %s", payload)
		}
		return value
	}
	for _, tc := range []struct {
		name, granted, requested string
		covers                   bool
	}{
		{"same", `{"servers":["docs","inventory"]}`, `{"servers":["docs","inventory"]}`, true},
		{"one of two", `{"servers":["docs","inventory"]}`, `{"servers":["inventory"]}`, true},
		{"other order", `{"servers":["docs","inventory"]}`, `{"servers":["inventory","docs"]}`, true},
		{"repeated target", `{"servers":["docs","inventory"]}`, `{"servers":["inventory","inventory"]}`, true},
		{"third target", `{"servers":["docs","inventory"]}`, `{"servers":["weather"]}`, false},
		{"one outside", `{"servers":["docs","inventory"]}`, `{"servers":["inventory","weather"]}`, false},
		{"two lists", `{"identities":["vega","agent-b"],"servers":["docs","inventory"]}`, `{"identities":["agent-b"],"servers":["docs"]}`, true},
		{"second list outside", `{"identities":["vega","agent-b"],"servers":["docs","inventory"]}`, `{"identities":["agent-b"],"servers":["weather"]}`, false},
		{"object elements", `{"servers":[{"server":"a","url":"https://a.test/mcp"},{"server":"b","url":"https://b.test/mcp"}]}`, `{"servers":[{"server":"b","url":"https://b.test/mcp"}]}`, true},
		{"object element differs", `{"servers":[{"server":"a","url":"https://a.test/mcp"}]}`, `{"servers":[{"server":"a","url":"https://evil.test/mcp"}]}`, false},
		{"scalar equal", `{"resource":"ilekun","servers":["a","b"]}`, `{"resource":"ilekun","servers":["a"]}`, true},
		{"scalar differs", `{"resource":"ilekun","servers":["a","b"]}`, `{"resource":"other","servers":["a"]}`, false},
		{"missing key", `{"resource":"ilekun","servers":["a","b"]}`, `{"servers":["a"]}`, false},
		{"extra key", `{"servers":["a","b"]}`, `{"resource":"ilekun","servers":["a"]}`, false},
		{"same count other keys", `{"servers":["a","b"]}`, `{"targets":["a"]}`, false},
		{"array for scalar", `{"server":"a"}`, `{"server":["a"]}`, false},
		{"scalar for array", `{"servers":["a","b"]}`, `{"servers":"a"}`, false},
		{"empty request list", `{"servers":["a"]}`, `{"servers":[]}`, false},
		{"empty lists", `{"servers":[]}`, `{"servers":[]}`, true},
		{"empty grant list", `{"servers":[]}`, `{"servers":["a"]}`, false},
		{"null grant list", `{"servers":null}`, `{"servers":["a"]}`, false},
		{"nested list is a value", `{"spec":{"servers":["a","b"]}}`, `{"spec":{"servers":["a"]}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := targetSubsetCovers(object(tc.granted), object(tc.requested)); got != tc.covers {
				t.Fatalf("covers=%v want=%v", got, tc.covers)
			}
		})
	}
	for _, payload := range []string{`["a"]`, `"a"`, `null`, `1`} {
		if _, ok := targetSubsetObject([]byte(payload)); ok {
			t.Fatalf("%s read as an object", payload)
		}
	}
}

func TestTargetSubsetAuthorization(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	f := newTargetSubsetFixture(t, now)
	hour := int64(3600)
	agentHour := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &hour}
	sessionHour := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &hour}
	both := f.grant("ilekun.server.manage", `{"servers":["docs","inventory"]}`, agentHour, now)
	subset := MatchOptions{TargetSubset: true}
	other := identity.Principal{AgentID: "other", SessionFingerprint: "session-a"}
	otherSession := identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-b"}
	for _, tc := range []struct {
		name      string
		principal identity.Principal
		scope     domain.Scope
		options   MatchOptions
		kind      string
		payload   string
		allowed   bool
	}{
		{"first target, session ask", f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["docs"]}`, true},
		{"second target, agent ask", f.session, domain.ScopeAgent, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, true},
		{"other session", otherSession, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, true},
		{"third target", f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["weather"]}`, false},
		{"third target, agent ask", f.session, domain.ScopeAgent, subset, "ilekun.server.manage", `{"servers":["weather"]}`, false},
		{"flag absent", f.session, domain.ScopeSession, MatchOptions{}, "ilekun.server.manage", `{"servers":["inventory"]}`, false},
		{"flag absent, agent ask", f.session, domain.ScopeAgent, MatchOptions{}, "ilekun.server.manage", `{"servers":["inventory"]}`, false},
		{"flag absent, exact", f.session, domain.ScopeSession, MatchOptions{}, "ilekun.server.manage", `{"servers":["docs","inventory"]}`, true},
		{"field subset only", f.session, domain.ScopeSession, MatchOptions{FieldSubset: true}, "ilekun.server.manage", `{"servers":["inventory"]}`, false},
		{"other type", f.session, domain.ScopeSession, subset, "ilekun.server.install", `{"servers":["inventory"]}`, false},
		{"other agent", other, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, false},
		{"mixed keys", f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"identities":["vega"],"servers":["inventory"]}`, false},
		{"not an object", f.session, domain.ScopeSession, subset, "ilekun.server.manage", `["inventory"]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := f.check(tc.principal, tc.scope, tc.options, tc.kind, tc.payload, now.Add(time.Second))
			if result.Allowed != tc.allowed {
				t.Fatalf("allowed=%v want=%v reason=%s", result.Allowed, tc.allowed, result.Reason)
			}
			if result.Allowed && (result.GrantID != both.ID || result.Scope != domain.ScopeAgent) {
				t.Fatalf("result=%#v want grant %s", result, both.ID)
			}
		})
	}

	// A session grant listing the targets covers its own session only.
	session := f.grant("ilekun.profile.assign", `{"identities":["agent-b","vega"],"servers":["docs","inventory"]}`, sessionHour, now)
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.profile.assign", `{"identities":["vega"],"servers":["inventory"]}`, now.Add(time.Second)); !result.Allowed || result.GrantID != session.ID || result.Scope != domain.ScopeSession {
		t.Fatalf("session subset=%#v", result)
	}
	if result := f.check(otherSession, domain.ScopeSession, subset, "ilekun.profile.assign", `{"identities":["vega"],"servers":["inventory"]}`, now.Add(time.Second)); result.Allowed {
		t.Fatalf("other session covered: %#v", result)
	}
	// A deprecated agent ask never matches session grants.
	if result := f.check(f.session, domain.ScopeAgent, subset, "ilekun.profile.assign", `{"identities":["vega"],"servers":["inventory"]}`, now.Add(time.Second)); result.Allowed {
		t.Fatalf("agent ask matched a session grant: %#v", result)
	}

	// Expired grants never match.
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, now.Add(time.Duration(hour+1)*time.Second)); result.Allowed {
		t.Fatalf("expired grant matched: %#v", result)
	}
	// Revoked grants never match.
	if err := f.store.RevokeGrant(t.Context(), both.ID, "human", "approver", "test", now.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, now.Add(3*time.Second)); result.Allowed {
		t.Fatalf("revoked grant matched: %#v", result)
	}
}

func TestTargetSubsetPrefersExactThenOrder(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	f := newTargetSubsetFixture(t, now)
	hour, eight := int64(3600), int64(8*3600)
	subset := MatchOptions{TargetSubset: true}
	short := f.grant("ilekun.server.manage", `{"servers":["docs","inventory"]}`, domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &hour}, now)
	long := f.grant("ilekun.server.manage", `{"servers":["inventory","weather"]}`, domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &eight}, now)
	// The later expiry wins among subset matches, as among exact ones.
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, now.Add(time.Second)); result.GrantID != long.ID {
		t.Fatalf("subset choice=%#v want %s", result, long.ID)
	}
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["docs"]}`, now.Add(time.Second)); result.GrantID != short.ID {
		t.Fatalf("subset choice=%#v want %s", result, short.ID)
	}
	// An exact grant wins over a subset match with a later expiry, even an
	// agent grant over a session subset.
	exact := f.grant("ilekun.server.manage", `{"servers":["inventory"]}`, domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &hour}, now)
	f.grant("ilekun.server.manage", `{"servers":["docs","inventory"]}`, domain.Option{Scope: domain.ScopeSession, TTLSeconds: &eight}, now)
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, now.Add(time.Second)); result.GrantID != exact.ID {
		t.Fatalf("exact did not win: %#v want %s", result, exact.ID)
	}
	if result := f.check(f.session, domain.ScopeAgent, subset, "ilekun.server.manage", `{"servers":["inventory"]}`, now.Add(time.Second)); result.GrantID != exact.ID {
		t.Fatalf("exact did not win on agent ask: %#v want %s", result, exact.ID)
	}
	// Among subset matches, a session grant comes before an agent grant.
	if result := f.check(f.session, domain.ScopeSession, subset, "ilekun.server.manage", `{"servers":["docs"]}`, now.Add(time.Second)); result.Scope != domain.ScopeSession {
		t.Fatalf("session subset not preferred: %#v", result)
	}
}

func TestTargetSubsetLegacyAuthorizeIsExact(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	f := newTargetSubsetFixture(t, now)
	hour := int64(3600)
	f.grant("ilekun.server.manage", `{"servers":["docs","inventory"]}`, domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &hour}, now)
	result, err := f.store.Authorize(t.Context(), f.service, f.session, domain.ScopeSession, "ilekun.server.manage", []byte(`{"servers":["inventory"]}`), "operation", now.Add(time.Second))
	if err != nil || result.Allowed {
		t.Fatalf("legacy authorize matched a subset: %#v err=%v", result, err)
	}
}
