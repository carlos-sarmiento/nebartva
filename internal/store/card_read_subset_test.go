package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

func TestFieldScopeValidation(t *testing.T) {
	scope := func(fields string) []byte {
		return []byte(`{"vault":{"email":"owner@example.test","origin":"https://vault.test"},"item_id":"one",` + fields + `}`)
	}
	for _, tc := range []struct {
		name, fields string
		valid        bool
	}{
		{"several", `"fields":["username","password","totp_code"]`, true},
		{"single", `"field":"pan"`, true},
		{"names are opaque", `"fields":["notes","anything-the-service-defines"]`, true},
		{"other members allowed", `"field":"attachment","attachment_id":"a1"`, true},
		{"duplicate", `"fields":["pan","pan"]`, false},
		{"empty list", `"fields":[]`, false},
		{"empty name", `"field":""`, false},
		{"empty name in list", `"fields":["pan",""]`, false},
		{"both representations", `"field":"pan","fields":["pan"]`, false},
		{"neither representation", `"all_fields":true`, false},
		{"field not a string", `"field":["pan"]`, false},
		{"fields not strings", `"fields":[1,2]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, valid := fieldScope(scope(tc.fields))
			if valid != tc.valid {
				t.Fatalf("valid=%v want=%v", valid, tc.valid)
			}
		})
	}
	for _, payload := range []string{`null`, `["pan"]`, `"pan"`, `{}`} {
		if _, _, valid := fieldScope([]byte(payload)); valid {
			t.Fatalf("payload %s accepted", payload)
		}
	}
}

func TestFieldSubsetCovers(t *testing.T) {
	const item = `"item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}`
	for _, tc := range []struct {
		name, granted, requested string
		covered                  bool
	}{
		{"opaque names", `{"fields":["notes","password"],` + item + `}`, `{"field":"notes",` + item + `}`, true},
		{"same set", `{"fields":["notes","password"],` + item + `}`, `{"fields":["password","notes"],` + item + `}`, true},
		{"single grant", `{"field":"notes",` + item + `}`, `{"fields":["notes"],` + item + `}`, true},
		{"not granted", `{"fields":["notes","password"],` + item + `}`, `{"field":"username",` + item + `}`, false},
		{"superset", `{"field":"notes",` + item + `}`, `{"fields":["notes","password"],` + item + `}`, false},
		{"equal qualifier", `{"attachment_id":"a1","fields":["attachment","password"],` + item + `}`, `{"attachment_id":"a1","field":"attachment",` + item + `}`, true},
		{"other qualifier", `{"attachment_id":"a1","fields":["attachment","password"],` + item + `}`, `{"attachment_id":"a2","field":"attachment",` + item + `}`, false},
		{"qualifier missing from request", `{"attachment_id":"a1","fields":["attachment","password"],` + item + `}`, `{"field":"attachment",` + item + `}`, false},
		{"qualifier missing from grant", `{"fields":["attachment","password"],` + item + `}`, `{"attachment_id":"a1","field":"attachment",` + item + `}`, false},
		{"other item", `{"fields":["notes","password"],` + item + `}`, `{"field":"notes","item_id":"two","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			grantedRest, granted, ok := fieldScope([]byte(tc.granted))
			requestedRest, requested, okRequest := fieldScope([]byte(tc.requested))
			if !ok || !okRequest {
				t.Fatal("fixture payload rejected")
			}
			if covered := fieldSubsetCovers(grantedRest, granted, requestedRest, requested); covered != tc.covered {
				t.Fatalf("covered=%v want=%v", covered, tc.covered)
			}
		})
	}
}

func TestCardFieldBundlePreservesAuthorizationBindings(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	publicKey, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(publicKey)}}}, Services: []config.ServiceConfig{{ID: "passvault", DisplayName: "Password Agent", Enabled: true, ServiceTokens: []config.Secret{"synthetic-service-token"}, CallbackOrigin: "https://passwords.test", ValidationCallbackToken: "synthetic-callback-token"}}}
	now := time.Unix(1_788_100_000, 0).UTC()
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.Service(ctx, "passvault")
	if err != nil {
		t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "one-session"}
	payload := []byte(`{"fields":["cardholder","pan","expiry_month","expiry_year","security_code"],"item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`)
	standing := false
	ttl := int64(300)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "password.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Read", Summary: "Five card fields"}}
	request, _, err := persistent.CreateRequest(ctx, CreateRequestParams{Principal: principal, Service: service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "synthetic"}, Input: domain.GrantRequestInput{Purpose: "synthetic test", Type: "password.read", Payload: payload, Scope: domain.ScopeSession, Standing: &standing, TTLSeconds: &ttl}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: validation, DecisionNonce: "nonce", Now: now, LifetimeSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := persistent.Decide(ctx, request.ID, "nonce", "approver", option, true, now)
	if err != nil || grant == nil {
		t.Fatal("missing finite grant", err)
	}
	// Construct a JSON field selection without changing the approved account/item.
	read := func(selection string) []byte {
		return []byte(`{` + selection + `,"item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`)
	}
	for index, tc := range []struct {
		name      string
		payload   []byte
		principal identity.Principal
		opted     bool
		scope     domain.Scope
		kind      string
		when      time.Time
		allowed   bool
	}{
		{"pan", read(`"field":"pan"`), principal, true, domain.ScopeSession, "password.read", now, true},
		{"holder", read(`"field":"cardholder"`), principal, true, domain.ScopeSession, "password.read", now, true},
		{"code", read(`"field":"security_code"`), principal, true, domain.ScopeSession, "password.read", now, true},
		{"expiry", read(`"fields":["expiry_month","expiry_year"]`), principal, true, domain.ScopeSession, "password.read", now, true},
		{"full", payload, principal, true, domain.ScopeSession, "password.read", now, true},
		{"wrong-item", []byte(`{"field":"pan","item_id":"other","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`), principal, true, domain.ScopeSession, "password.read", now, false},
		{"wrong-origin", []byte(`{"field":"pan","item_id":"one","vault":{"email":"owner@example.test","origin":"https://other.test"}}`), principal, true, domain.ScopeSession, "password.read", now, false},
		{"wrong-email", []byte(`{"field":"pan","item_id":"one","vault":{"email":"other@example.test","origin":"https://vault.test"}}`), principal, true, domain.ScopeSession, "password.read", now, false},
		{"wrong-session", read(`"field":"pan"`), identity.Principal{AgentID: "agent-a", SessionFingerprint: "other-session"}, true, domain.ScopeSession, "password.read", now, false},
		{"wrong-agent", read(`"field":"pan"`), identity.Principal{AgentID: "other", SessionFingerprint: "one-session"}, true, domain.ScopeSession, "password.read", now, false},
		{"no-opt-in", read(`"field":"pan"`), principal, false, domain.ScopeSession, "password.read", now, false},
		{"standing-route", read(`"field":"pan"`), principal, true, domain.ScopeAgent, "password.read", now, false},
		{"wrong-capability", read(`"field":"pan"`), principal, true, domain.ScopeSession, "password.edit", now, false},
		{"login-field", read(`"field":"password"`), principal, true, domain.ScopeSession, "password.read", now, false},
		{"mixed-fields", read(`"fields":["pan","password"]`), principal, true, domain.ScopeSession, "password.read", now, false},
		{"expired", read(`"field":"pan"`), principal, true, domain.ScopeSession, "password.read", now.Add(301 * time.Second), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := persistent.AuthorizeAttested(ctx, service, tc.principal, "local", fmt.Sprintf("card-%d", index), fmt.Sprintf("card-fingerprint-%d", index), tc.scope, MatchOptions{FieldSubset: tc.opted}, tc.kind, tc.payload, "operation", tc.when.Add(time.Minute), tc.when)
			if err != nil || result.Authorization.Allowed != tc.allowed {
				t.Fatalf("allowed=%v want=%v error=%v reason=%s", result.Authorization.Allowed, tc.allowed, err, result.Authorization.Reason)
			}
		})
	}
	if err := persistent.RevokeGrant(ctx, grant.ID, "human", "approver", "synthetic test", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	revoked, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "card-revoked", "card-fingerprint-revoked", domain.ScopeSession, MatchOptions{FieldSubset: true}, "password.read", read(`"field":"pan"`), "operation", now.Add(time.Minute), now.Add(2*time.Second))
	if err != nil || revoked.Authorization.Allowed {
		t.Fatal("revoked card grant authorized", err)
	}
}
