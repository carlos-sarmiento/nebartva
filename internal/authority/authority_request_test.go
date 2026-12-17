package authority

import (
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// allowAuthority lets the Ilekun relay reach the authority's own MCP endpoint.
// Signers require no audience-specific configuration.
func allowAuthority(cfg *config.Config) {
	cfg.RequestAttestation.Signers[1].AllowRelay = true
}

func (h *ilekunHarness) channelLocal(key ed25519.PrivateKey, agentID, runtimeID string, issuedAt, expiresAt int64, approvalChannel *nebartvamint.Channel) string {
	h.t.Helper()
	token, err := nebartvamint.LocalSession(key, nebartvamint.LocalSessionClaims{AgentID: agentID, SessionID: agentID + "-session", RuntimeID: runtimeID, IssuedAt: issuedAt, ExpiresAt: expiresAt, ApprovalChannel: approvalChannel})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

// authorityFixture is an agent's request_grant call to Ilekun, and Ilekun's
// rewrite of it for the authority's own MCP endpoint.
type authorityFixture struct {
	h        *ilekunHarness
	start    int64
	original nebartvamint.RequestBinding
	rewrite  nebartvamint.RequestBinding
}

func newAuthorityFixture(t *testing.T, mutate func(*config.Config)) *authorityFixture {
	h := newIlekunHarness(t, mutate)
	return &authorityFixture{
		h:        h,
		start:    h.now.Unix(),
		original: nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"nebartva__request_grant"}}`)),
		rewrite:  nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"request_grant"}}`)),
	}
}

// inbound mints the agent's attestation to Ilekun, and consumes it as
// Ilekun's own check would when consume is true.
func (f *authorityFixture) inbound(t *testing.T, approvalChannel *nebartvamint.Channel, consume bool) string {
	t.Helper()
	h := f.h
	token := h.attest(h.arkKey, "host-signer", h.channelLocal(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290, approvalChannel), "ilekun", f.original, h.jti(), f.start)
	if consume {
		authenticated, err := h.authority.AuthenticateAttested(t.Context(), h.services["ilekun"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(f.original)})
		if err != nil || !authenticated.Authenticated {
			t.Fatalf("inbound authentication=%#v err=%v", authenticated, err)
		}
	}
	return token
}

func (f *authorityFixture) relayed(inbound string, jti string) string {
	return f.h.relay(f.h.relayKey, "ilekun", requestattestation.AuthorityServiceID, inbound, f.rewrite, jti, f.start+1)
}

func TestAuthorityRequestRelayedCarriesAssertionChannel(t *testing.T) {
	f := newAuthorityFixture(t, allowAuthority)
	h := f.h
	ikat := &nebartvamint.Channel{Adapter: "ikat", Target: "room-1"}
	inbound := f.inbound(t, ikat, true)
	h.now = time.Unix(f.start+2, 0).UTC()
	jti := h.jti()
	token := f.relayed(inbound, jti)

	caller, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite))
	want := identity.Principal{AgentID: "agent-a", SessionFingerprint: identity.Fingerprint(h.authority.cfg().FingerprintKey(), "agent-a-session"), IssuedAt: time.Unix(f.start-10, 0).UTC()}
	if err != nil || caller.Principal != want || caller.RelayID != "ilekun" || caller.ApprovalChannel == nil || *caller.ApprovalChannel != (domain.Channel{Adapter: "ikat", Target: "room-1"}) {
		t.Fatalf("relayed authority request=%#v err=%v", caller, err)
	}

	// The jti is claimed: an exact repeat is a replay, a changed request
	// with the same outer jti a conflict.
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite)); err == nil || err.Error() != "replay_detected" {
		t.Fatalf("repeated authority request err=%v", err)
	}
	changed := f.rewrite
	changed.BodySHA256 = nebartvamint.BodySHA256([]byte(`{"changed":true}`))
	conflicting := h.relay(h.relayKey, "ilekun", requestattestation.AuthorityServiceID, inbound, changed, jti, f.start+1)
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), conflicting, observed(changed)); err == nil || err.Error() != "replay_conflict" {
		t.Fatalf("changed authority request with reused jti err=%v", err)
	}

	// One inbound request may produce several relayed requests, and a
	// headless session carries no channel.
	headless := f.inbound(t, nil, true)
	caller, err = h.authority.AuthenticateAuthorityRequest(t.Context(), f.relayed(headless, h.jti()), observed(f.rewrite))
	if err != nil || caller.Principal.AgentID != "agent-a" || caller.ApprovalChannel != nil {
		t.Fatalf("headless authority request=%#v err=%v", caller, err)
	}
}

func TestAuthorityRequestDirectAttestation(t *testing.T) {
	f := newAuthorityFixture(t, allowAuthority)
	h := f.h
	operator := nebartvamint.OperatorChannel
	token := h.attest(h.arkKey, "host-signer", h.channelLocal(h.agentKey, "agent-a", "agent-runtime", f.start, f.start+300, &operator), requestattestation.AuthorityServiceID, f.rewrite, h.jti(), f.start)
	caller, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite))
	if err != nil || caller.Principal.AgentID != "agent-a" || caller.RelayID != "" || caller.ApprovalChannel == nil || *caller.ApprovalChannel != (domain.Channel{Adapter: "operator", Target: "ui"}) {
		t.Fatalf("direct authority request=%#v err=%v", caller, err)
	}
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite)); err == nil || err.Error() != "replay_detected" {
		t.Fatalf("repeated direct authority request err=%v", err)
	}
	// An attestation addressed to the authority is useless at a service.
	result, err := h.authority.AuthenticateAttested(t.Context(), h.services["inventory"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: h.attest(h.arkKey, "host-signer", h.channelLocal(h.agentKey, "agent-a", "agent-runtime", f.start, f.start+300, nil), requestattestation.AuthorityServiceID, f.rewrite, h.jti(), f.start), Observed: observed(f.rewrite)})
	if err != nil || result.Authenticated || result.Reason != "request_attestation_invalid" {
		t.Fatalf("authority attestation at a service=%#v err=%v", result, err)
	}
}

func TestAuthorityRequestDenials(t *testing.T) {
	for name, test := range map[string]struct {
		mutate func(*config.Config)
		build  func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding)
		reason string
	}{
		"relayed with service audience": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound(t, nil, true), f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"direct with service audience": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return f.h.attest(f.h.arkKey, "host-signer", f.h.local(f.h.agentKey, "agent-a", "agent-runtime", f.start, f.start+300), "inventory", f.rewrite, f.h.jti(), f.start), f.rewrite
		}, "request_attestation_invalid"},
		"inbound addressed to Ilekun presented directly": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return f.inbound(t, nil, false), f.original
		}, "request_attestation_invalid"},
		"signer does not allow relay": {func(cfg *config.Config) { cfg.RequestAttestation.Signers[1].AllowRelay = false }, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return f.relayed(f.inbound(t, nil, true), f.h.jti()), f.rewrite
		}, "request_attestation_invalid"},
		"tampered body": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			changed := f.rewrite
			changed.BodySHA256 = nebartvamint.BodySHA256([]byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"release_grant"}}`))
			return f.relayed(f.inbound(t, nil, true), f.h.jti()), changed
		}, "request_binding_mismatch"},
		"changed path": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			changed := f.rewrite
			changed.PathQuery = "/mcp/"
			return f.relayed(f.inbound(t, nil, true), f.h.jti()), changed
		}, "request_binding_mismatch"},
		"unconsumed inbound": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return f.relayed(f.inbound(t, nil, false), f.h.jti()), f.rewrite
		}, RelayInboundUnconsumedReason},
		"expired outer token": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			token := f.relayed(f.inbound(t, nil, true), f.h.jti())
			f.h.now = time.Unix(f.start+31, 0).UTC()
			return token, f.rewrite
		}, "request_attestation_invalid"},
		"garbage": {allowAuthority, func(t *testing.T, f *authorityFixture) (string, nebartvamint.RequestBinding) {
			return "not.a.token", f.rewrite
		}, "request_attestation_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newAuthorityFixture(t, test.mutate)
			token, binding := test.build(t, f)
			if f.h.now.Unix() == f.start {
				f.h.now = time.Unix(f.start+2, 0).UTC()
			}
			caller, err := f.h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(binding))
			if err == nil || err.Error() != test.reason || caller.Principal.AgentID != "" {
				t.Fatalf("caller=%#v err=%v, want %s", caller, err, test.reason)
			}
		})
	}
}

// A relayed request presented before Ilekun consumed its inbound attestation
// is denied without claiming its jti, so it succeeds once Ilekun catches up.
func TestAuthorityRequestUnconsumedInboundIsRetryable(t *testing.T) {
	f := newAuthorityFixture(t, allowAuthority)
	h := f.h
	inbound := f.inbound(t, nil, false)
	h.now = time.Unix(f.start+2, 0).UTC()
	token := f.relayed(inbound, h.jti())
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite)); err == nil || err.Error() != RelayInboundUnconsumedReason {
		t.Fatalf("before consumption err=%v", err)
	}
	if authenticated, err := h.authority.AuthenticateAttested(t.Context(), h.services["ilekun"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: inbound, Observed: observed(f.original)}); err != nil || !authenticated.Authenticated {
		t.Fatalf("inbound authentication=%#v err=%v", authenticated, err)
	}
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), token, observed(f.rewrite)); err != nil {
		t.Fatalf("after consumption err=%v", err)
	}
}

func TestLocalAssertionApprovalChannelIsStrict(t *testing.T) {
	h := newIlekunHarness(t, nil)
	now := h.now.Unix()
	skew := h.authority.cfg().AttestationFutureClockSkew()
	claims := requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300, Audience: requestattestation.LocalAudience, ApprovalChannel: &domain.Channel{Adapter: "ikat", Target: "room-1"}}
	verified, _, err := requestattestation.VerifyLocalAssertion(rawJWS(t, h.agentKey, requestattestation.LocalAssertionType, claims), h.authority.principals, h.now, skew)
	if err != nil || verified.ApprovalChannel == nil || *verified.ApprovalChannel != *claims.ApprovalChannel {
		t.Fatalf("local assertion with channel=%#v err=%v", verified, err)
	}
	extra := struct {
		requestattestation.LocalAssertionClaims
		Extra bool `json:"extra"`
	}{claims, true}
	if _, _, err := requestattestation.VerifyLocalAssertion(rawJWS(t, h.agentKey, requestattestation.LocalAssertionType, extra), h.authority.principals, h.now, skew); err == nil {
		t.Fatal("local assertion with an unknown claim accepted")
	}
	for _, invalid := range []domain.Channel{{Adapter: "operator", Target: "chat"}, {Adapter: "slack", Target: "x"}, {Adapter: "ikat"}, {Adapter: "ikat", Target: "a\nb"}} {
		candidate := claims
		candidate.ApprovalChannel = &invalid
		if _, _, err := requestattestation.VerifyLocalAssertion(rawJWS(t, h.agentKey, requestattestation.LocalAssertionType, candidate), h.authority.principals, h.now, skew); err == nil {
			t.Fatalf("local assertion with channel %+v accepted", invalid)
		}
	}
	// A local assertion with a channel still works at an ordinary service.
	binding := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{}`))
	token := h.attest(h.arkKey, "host-signer", rawJWS(t, h.agentKey, requestattestation.LocalAssertionType, claims), "inventory", binding, h.jti(), now)
	result, err := h.authority.AuthenticateAttested(t.Context(), h.services["inventory"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(binding)})
	if err != nil || !result.Authenticated || result.AgentID != "agent-a" {
		t.Fatalf("service authentication with channel=%#v err=%v", result, err)
	}
}

func TestAuthorityServiceIDIsReserved(t *testing.T) {
	// Signers and relays may allow the authority although no service is
	// registered under its ID.
	h := newIlekunHarness(t, allowAuthority)
	if err := h.authority.cfg().Validate(); err != nil && !strings.Contains(err.Error(), "server") && !strings.Contains(err.Error(), "operator") {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*config.Config){
		"configured service": func(cfg *config.Config) {
			cfg.Services = append(cfg.Services, cfg.Services[0])
			cfg.Services[len(cfg.Services)-1].ID = requestattestation.AuthorityServiceID
			cfg.Services[len(cfg.Services)-1].ServiceTokens = []config.Secret{"nebartva-service-token-at-least-32-bytes"}
			cfg.Services[len(cfg.Services)-1].ValidationCallbackToken = "nebartva-callback-token-at-least-32-bytes"
		},
		"relay inbound service": func(cfg *config.Config) {
			cfg.RequestAttestation.Signers[1].ID = requestattestation.AuthorityServiceID
		},
	} {
		cfg := *h.authority.cfg()
		cfg.Services = append([]config.ServiceConfig{}, cfg.Services...)
		attestation := *cfg.RequestAttestation
		attestation.Signers = append([]config.RequestSignerConfig{}, attestation.Signers...)
		cfg.RequestAttestation = &attestation
		mutate(&cfg)
		if err := errors.Join(cfg.Validate(), cfg.ValidateServiceReferences(cfg.Services)); err == nil || !strings.Contains(err.Error(), requestattestation.AuthorityServiceID) && !strings.Contains(err.Error(), "inbound_service") {
			t.Fatalf("%s: err=%v", name, err)
		}
	}

	err := h.authority.SaveRegistration(t.Context(), "service", RegistrationInput{ID: requestattestation.AuthorityServiceID, Create: true, Enabled: true, DisplayName: "Nebartva", CallbackOrigin: "https://nebartva.example.test", ServiceTokens: []string{strings.Repeat("s", 40)}, CallbackToken: strings.Repeat("c", 40)}, "operator")
	if err == nil || err.Error() != "service_id_reserved" {
		t.Fatalf("dashboard registration of the reserved ID err=%v", err)
	}
	if _, err := h.store.Service(t.Context(), requestattestation.AuthorityServiceID); err == nil {
		t.Fatal("reserved service row created")
	}
	// A row registered before the reservation cannot authenticate.
	legacy := config.ServiceConfig{ID: requestattestation.AuthorityServiceID, Enabled: true, DisplayName: "Legacy", CallbackOrigin: "https://nebartva.example.test", ServiceTokens: []config.Secret{config.Secret(strings.Repeat("l", 40))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 40))}
	if err := h.store.SaveService(t.Context(), legacy, true, "operator", h.now); err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.AuthenticateService(t.Context(), strings.Repeat("l", 40)); err == nil {
		t.Fatal("legacy service under the reserved ID authenticated")
	}
}
