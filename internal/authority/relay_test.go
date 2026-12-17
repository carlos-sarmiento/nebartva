package authority

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

type relayFixture struct {
	h        *ilekunHarness
	start    int64
	inbound  string
	rewrite  nebartvamint.RequestBinding
	original nebartvamint.RequestBinding
}

func newRelayFixture(t *testing.T) *relayFixture {
	h := newIlekunHarness(t, nil)
	h.grantViaOperator(h.approval(h.agentKey, "agent-a", "agent-runtime", &nebartvamint.OperatorChannel), "inventory", "inventory.read", json.RawMessage(`{"tool":"search"}`), true)
	start := h.now.Unix()
	original := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"inventory__search"}}`))
	inbound := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", start-10, start+290), "ilekun", original, h.jti(), start)
	rewrite := nebartvamint.NewBinding("POST", "/mcp/", "application/json", "idem-relay-0001", []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search"}}`))
	f := &relayFixture{h: h, start: start, inbound: inbound, rewrite: rewrite, original: original}
	// Ilekun consumes the inbound attestation with its own check first.
	f.consume(t, inbound, original)
	return f
}

// consume authenticates an inbound attestation as the relay's own service.
func (f *relayFixture) consume(t *testing.T, inbound string, binding nebartvamint.RequestBinding) {
	t.Helper()
	authenticated, err := f.h.authority.AuthenticateAttested(t.Context(), f.h.services["ilekun"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: inbound, Observed: observed(binding)})
	if err != nil || !authenticated.Authenticated || authenticated.AgentID != "agent-a" {
		t.Fatalf("inbound authentication=%#v err=%v", authenticated, err)
	}
}

func (f *relayFixture) authorize(t *testing.T, serviceID, token string, binding nebartvamint.RequestBinding, payload string) requestattestation.AuthorizationResponse {
	t.Helper()
	result, err := f.h.authority.AuthorizeAttested(t.Context(), f.h.services[serviceID], requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(binding), Capability: requestattestation.Capability{Type: "inventory.read", Payload: json.RawMessage(payload)}})
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestRelayedAttestationAuthorizesRewrittenRequest(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	jti := h.jti()
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, jti, f.start+1)
	h.now = h.now.Add(2 * time.Second)

	allowed := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`)
	if !allowed.Allowed || allowed.Retry || allowed.CorrelationID != jti {
		t.Fatalf("relayed request=%#v", allowed)
	}
	retry := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`)
	if !retry.Allowed || !retry.Retry {
		t.Fatalf("exact retry=%#v", retry)
	}
	conflict := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"other"}`)
	if conflict.Allowed || conflict.Reason != "replay_conflict" {
		t.Fatalf("reused outer jti with changed inputs=%#v", conflict)
	}
	history, err := h.authority.AuthorizationHistory(t.Context(), store.AuthorizationFilter{HistoryQuery: store.HistoryQuery{Clauses: []store.HistoryClause{{Field: "agent", Values: []string{"agent-a"}}, {Field: "service", Values: []string{"inventory"}}}, Limit: 10}})
	if err != nil || len(history.Items) == 0 {
		t.Fatalf("relayed principal missing from history: %#v %v", history, err)
	}

	// One inbound request may produce several relayed requests.
	second := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	if result := f.authorize(t, "inventory", second, f.rewrite, `{"tool":"search"}`); !result.Allowed || result.Retry {
		t.Fatalf("second relayed request=%#v", result)
	}

	// A relay and a signer that share an ID and a jti never share a replay row.
	sameJTI := h.attest(h.signerKey, "ilekun", h.local(h.issuerKey, "ilekun.dev-laptop", "ilekun", h.now.Unix(), h.now.Unix()+300), "inventory", f.rewrite, jti, h.now.Unix())
	if result := f.authorize(t, "inventory", sameJTI, f.rewrite, `{"tool":"search"}`); result.Reason == "replay_conflict" || result.Retry {
		t.Fatalf("signer attestation collided with relay replay row: %#v", result)
	}
}

func TestRelayedAttestationDenials(t *testing.T) {
	for name, test := range map[string]struct {
		build  func(f *relayFixture) (serviceID, token string, binding nebartvamint.RequestBinding)
		reason string
	}{
		"changed rewritten body": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			changed := f.rewrite
			changed.BodySHA256 = nebartvamint.BodySHA256([]byte(`{"changed":true}`))
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1), changed
		}, "request_binding_mismatch"},
		"original request instead of rewrite": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.original
		}, "request_binding_mismatch"},
		"wrong audience": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "wiki", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"registered upstream without a grant": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "docs", f.h.relay(f.h.relayKey, "ilekun", "docs", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "no_matching_grant"},
		"relay to its own inbound service": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "ilekun", f.h.relay(f.h.relayKey, "ilekun", "ilekun", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"expired outer token": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			token := f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1)
			f.h.now = time.Unix(f.start+31, 0).UTC()
			return "inventory", token, f.rewrite
		}, "request_attestation_invalid"},
		"outer minted after inbound expired": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			f.h.now = time.Unix(f.start+31, 0).UTC()
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+30), f.rewrite
		}, "request_attestation_invalid"},
		"outer minted before inbound": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start-6), f.rewrite
		}, "request_attestation_invalid"},
		"outer from the future": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+8), f.rewrite
		}, "request_attestation_invalid"},
		"inbound with wrong audience": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			inbound := f.h.attest(f.h.arkKey, "host-signer", f.h.local(f.h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "inventory", f.original, f.h.jti(), f.start)
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"inbound local assertion expired": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			inbound := f.h.attest(f.h.arkKey, "host-signer", f.h.local(f.h.agentKey, "agent-a", "agent-runtime", f.start-300, f.start), "ilekun", f.original, f.h.jti(), f.start-5)
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"inbound signed by unknown key": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			inbound := f.h.attest(f.h.offKey, "host-signer", f.h.local(f.h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "ilekun", f.original, f.h.jti(), f.start)
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"nested relay": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			inner := f.h.relay(f.h.relayKey, "ilekun", "ilekun", f.inbound, f.original, f.h.jti(), f.start+1)
			return "inventory", f.h.relay(f.h.relayKey, "ilekun", "inventory", inner, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"disabled relay": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.offKey, "off-relay", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"unknown relay": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.relayKey, "host-signer", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"relay signed with another key": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", f.h.relay(f.h.offKey, "ilekun", "inventory", f.inbound, f.rewrite, f.h.jti(), f.start+1), f.rewrite
		}, "request_attestation_invalid"},
		"relayed claims under the v1 type": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", rawJWS(t, f.h.relayKey, requestattestation.AttestationType, requestattestation.RelayedAttestationClaims{Version: requestattestation.RelayedVersion, RelayID: "ilekun", ServiceID: "inventory", Inbound: f.inbound, Request: observed(f.rewrite), JTI: f.h.jti(), IssuedAt: f.start + 1, ExpiresAt: f.start + 31}), f.rewrite
		}, "request_attestation_invalid"},
		"relayed token longer than 32 KiB": {func(f *relayFixture) (string, string, nebartvamint.RequestBinding) {
			return "inventory", strings.Repeat("a", requestattestation.MaximumRelayedCompactBytes+1), f.rewrite
		}, "request_attestation_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newRelayFixture(t)
			f.h.now = time.Unix(f.start+2, 0).UTC()
			serviceID, token, binding := test.build(f)
			result := f.authorize(t, serviceID, token, binding, `{"tool":"search"}`)
			if result.Allowed || result.Reason != test.reason {
				t.Fatalf("result=%#v, want %s", result, test.reason)
			}
		})
	}
}

func TestRelayedAttestationFreshnessWindow(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	// Minted in the last second of the inbound's validity and checked after
	// the inbound expired: still within the relayed freshness rule.
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+29)
	h.now = time.Unix(f.start+45, 0).UTC()
	if result := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`); !result.Allowed {
		t.Fatalf("relay minted while inbound was valid denied: %#v", result)
	}
	// Minted within the clock skew before the inbound's iat.
	h.now = time.Unix(f.start, 0).UTC()
	early := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start-5)
	if result := f.authorize(t, "inventory", early, f.rewrite, `{"tool":"search"}`); !result.Allowed {
		t.Fatalf("relay within skew denied: %#v", result)
	}
}

func TestRelayedAttestationAuthentication(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	authenticate := func(token string, binding nebartvamint.RequestBinding) requestattestation.AuthenticationResponse {
		result, err := h.authority.AuthenticateAttested(t.Context(), h.services["inventory"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(binding)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	result := authenticate(token, f.rewrite)
	if !result.Authenticated || result.AgentID != "agent-a" || result.ExpiresAt == nil || *result.ExpiresAt != f.start+31 {
		t.Fatalf("relayed authentication=%#v", result)
	}
	if repeated := authenticate(token, f.rewrite); repeated.Authenticated || !repeated.Retry {
		t.Fatalf("repeated relayed authentication=%#v", repeated)
	}
	// Authentication and authorization share the relay's replay namespace.
	if reused := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`); reused.Allowed || reused.Reason != "replay_conflict" {
		t.Fatalf("authentication reused as authorization=%#v", reused)
	}
	if mismatch := authenticate(h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), f.original); mismatch.Authenticated || mismatch.Reason != "request_binding_mismatch" {
		t.Fatalf("relayed authentication with wrong binding=%#v", mismatch)
	}

	// A relayed token above the 16 KiB attestation bound is still accepted.
	longPath := "/mcp?pad=" + strings.Repeat("p", 4000)
	bigOriginal := nebartvamint.NewBinding("POST", longPath, strings.Repeat("c", 500), strings.Repeat("k", 256), []byte("{}"))
	bigInbound := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "ilekun", bigOriginal, h.jti(), f.start)
	f.consume(t, bigInbound, bigOriginal)
	bigRewrite := nebartvamint.NewBinding("POST", longPath, strings.Repeat("c", 500), strings.Repeat("q", 256), []byte("{}"))
	big := h.relay(h.relayKey, "ilekun", "inventory", bigInbound, bigRewrite, h.jti(), f.start+1)
	if len(big) <= requestattestation.MaximumCompactBytes {
		t.Fatalf("relayed token is only %d bytes", len(big))
	}
	if result := authenticate(big, bigRewrite); !result.Authenticated {
		t.Fatalf("large relayed token rejected: %#v", result)
	}
}

func TestRelayedAttestationRequiresConsumedInbound(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	// The upstream sees the relayed request before Ilekun consumed the inbound
	// attestation: denied, and the outer jti is not burned.
	inbound := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "ilekun", f.original, h.jti(), f.start)
	token := h.relay(h.relayKey, "ilekun", "inventory", inbound, f.rewrite, h.jti(), f.start+1)
	if result := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`); result.Allowed || result.Reason != RelayInboundUnconsumedReason {
		t.Fatalf("relay before consumption=%#v", result)
	}
	f.consume(t, inbound, f.original)
	if result := f.authorize(t, "inventory", token, f.rewrite, `{"tool":"search"}`); !result.Allowed || result.Retry {
		t.Fatalf("relay after consumption=%#v", result)
	}

	// An inbound attestation the relay's service was denied for does not
	// count as consumed.
	denied := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "ilekun", f.original, h.jti(), f.start)
	refusal, err := h.authority.AuthorizeAttested(t.Context(), h.services["ilekun"], requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: denied, Observed: observed(f.original), Capability: requestattestation.Capability{Type: "ilekun.server", Payload: json.RawMessage(`{"server":"inventory"}`)}})
	if err != nil || refusal.Allowed {
		t.Fatalf("inbound authorization=%#v err=%v", refusal, err)
	}
	if result := f.authorize(t, "inventory", h.relay(h.relayKey, "ilekun", "inventory", denied, f.rewrite, h.jti(), f.start+1), f.rewrite, `{"tool":"search"}`); result.Allowed || result.Reason != RelayInboundUnconsumedReason {
		t.Fatalf("relay of a denied inbound=%#v", result)
	}

	// An inbound attestation consumed by another service is not proof either.
	elsewhereJTI := h.jti()
	elsewhere := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "ilekun", f.original, elsewhereJTI, f.start)
	if _, _, err := h.store.ClaimAuthentication(t.Context(), "inventory", "host-signer", elsewhereJTI, "fingerprint", time.Unix(f.start+30, 0), h.now); err != nil {
		t.Fatal(err)
	}
	if result := f.authorize(t, "inventory", h.relay(h.relayKey, "ilekun", "inventory", elsewhere, f.rewrite, h.jti(), f.start+1), f.rewrite, `{"tool":"search"}`); result.Allowed || result.Reason != RelayInboundUnconsumedReason {
		t.Fatalf("relay of an inbound consumed elsewhere=%#v", result)
	}
}

func TestRelayedAttestationKillSwitchesAndGrantScope(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	// Signers have no service scope. A relay may reach another registered
	// service, but the principal still needs a grant for that destination.
	if result := f.authorize(t, "wiki", h.relay(h.relayKey, "ilekun", "wiki", f.inbound, f.rewrite, h.jti(), f.start+1), f.rewrite, `{"tool":"search"}`); result.Allowed || result.Reason != "no_matching_grant" {
		t.Fatalf("relay without an upstream grant=%#v", result)
	}
	// Disabling the relay's inbound service stops relayed requests at once.
	if err := h.authority.SetServiceEnabled(t.Context(), "ilekun", false, "operator"); err != nil {
		t.Fatal(err)
	}
	if result := f.authorize(t, "inventory", h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), f.rewrite, `{"tool":"search"}`); result.Allowed || result.Reason != "request_attestation_invalid" {
		t.Fatalf("relay with its inbound service disabled=%#v", result)
	}
	if err := h.authority.SetServiceEnabled(t.Context(), "ilekun", true, "operator"); err != nil {
		t.Fatal(err)
	}
	if result := f.authorize(t, "inventory", h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), f.rewrite, `{"tool":"search"}`); !result.Allowed {
		t.Fatalf("relay after re-enabling=%#v", result)
	}
}

func TestIncludePrincipalIsOptInAndFingerprinted(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	request := func(token string, include bool) requestattestation.AuthorizationRequest {
		return requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(f.rewrite), Capability: requestattestation.Capability{Type: "inventory.read", Payload: json.RawMessage(`{"tool":"search"}`)}, IncludePrincipal: include}
	}
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	plain, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(token, false))
	if err != nil || !plain.Allowed || plain.Principal != nil {
		t.Fatalf("principal without opt-in: %#v %v", plain, err)
	}
	encoded, _ := json.Marshal(plain)
	if strings.Contains(string(encoded), "principal") {
		t.Fatalf("default answer carries principal: %s", encoded)
	}
	// Asking for the principal with the same jti is a different request.
	if conflict, _ := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(token, true)); conflict.Allowed || conflict.Reason != "replay_conflict" {
		t.Fatalf("include_principal outside the replay fingerprint: %#v", conflict)
	}
	fresh := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	with, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(fresh, true))
	want := requestattestation.VerifiedPrincipal{AgentID: "agent-a", RuntimeID: "agent-runtime", SessionFingerprint: identity.Fingerprint(h.authority.cfg().FingerprintKey(), "agent-a-session"), RelayID: "ilekun"}
	if err != nil || !with.Allowed || with.Principal == nil || *with.Principal != want {
		t.Fatalf("relayed principal: %#v %v", with, err)
	}
	if retry, _ := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(fresh, true)); !retry.Retry || retry.Principal == nil || *retry.Principal != want {
		t.Fatalf("retry principal: %#v", retry)
	}
	// A denial never carries a principal.
	other := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	deniedRequest := request(other, true)
	deniedRequest.Capability.Payload = json.RawMessage(`{"tool":"other"}`)
	if denied, _ := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], deniedRequest); denied.Allowed || denied.Principal != nil {
		t.Fatalf("denial carries principal: %#v", denied)
	}

	// Authentication answers the same shape on request.
	authenticate := func(token string, include bool) requestattestation.AuthenticationResponse {
		result, err := h.authority.AuthenticateAttested(t.Context(), h.services["inventory"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(f.rewrite), IncludePrincipal: include})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := authenticate(h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), false); !result.Authenticated || result.Principal != nil {
		t.Fatalf("authentication principal without opt-in: %#v", result)
	}
	authToken := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	if result := authenticate(authToken, true); !result.Authenticated || result.Principal == nil || *result.Principal != want {
		t.Fatalf("authentication principal: %#v", result)
	}
	if conflict := authenticate(authToken, false); conflict.Authenticated || conflict.Reason != "replay_conflict" {
		t.Fatalf("authentication include_principal outside the fingerprint: %#v", conflict)
	}
}

func TestRequestChannelIsVerifiedOptInAndFingerprinted(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	const session = "ikat-00000000-0000-7000-8000-0000000000a1"
	local, err := nebartvamint.LocalSession(h.agentKey, nebartvamint.LocalSessionClaims{AgentID: "agent-a", SessionID: session, RuntimeID: "agent-runtime", IssuedAt: f.start - 10, ExpiresAt: f.start + 290})
	if err != nil {
		t.Fatal(err)
	}
	inbound := h.attest(h.arkKey, "host-signer", local, "ilekun", f.original, h.jti(), f.start)
	f.consume(t, inbound, f.original)
	fresh := func() string {
		return h.relay(h.relayKey, "ilekun", "inventory", inbound, f.rewrite, h.jti(), f.start+1)
	}
	request := func(token string, include bool) requestattestation.AuthorizationRequest {
		return requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(f.rewrite), Capability: requestattestation.Capability{Type: "inventory.read", Payload: json.RawMessage(`{"tool":"search"}`)}, IncludePrincipal: true, IncludeRequestChannel: include}
	}
	token := fresh()
	plain, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(token, false))
	if err != nil || !plain.Allowed || plain.RequestChannel != "" {
		t.Fatalf("without opt-in: %#v %v", plain, err)
	}
	encoded, _ := json.Marshal(plain)
	if strings.Contains(string(encoded), "request_channel") || strings.Contains(string(encoded), session) {
		t.Fatalf("unrequested provenance exposed: %s", encoded)
	}
	conflict, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(token, true))
	if err != nil || conflict.Allowed || conflict.Reason != "replay_conflict" || conflict.RequestChannel != "" {
		t.Fatalf("opt-in outside fingerprint: %#v %v", conflict, err)
	}
	for _, token := range []string{fresh(), h.attest(h.arkKey, "host-signer", local, "inventory", f.rewrite, h.jti(), f.start+1)} {
		result, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], request(token, true))
		if err != nil || !result.Allowed || result.RequestChannel != "ikat:00000000-0000-7000-8000-0000000000a1" || result.Principal.AgentID != "agent-a" {
			t.Fatalf("verified provenance: %#v %v", result, err)
		}
		encoded, _ := json.Marshal(result)
		if strings.Contains(string(encoded), session) {
			t.Fatalf("raw session exposed: %s", encoded)
		}
	}
	deniedRequest := request(fresh(), true)
	deniedRequest.Capability.Payload = json.RawMessage(`{"tool":"other"}`)
	denied, err := h.authority.AuthorizeAttested(t.Context(), h.services["inventory"], deniedRequest)
	if err != nil || denied.Allowed || denied.RequestChannel != "" {
		t.Fatalf("denial provenance: %#v %v", denied, err)
	}
}
