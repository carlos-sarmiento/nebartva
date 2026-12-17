package authority

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// include_session_id adds the raw session ID to the principal only for a
// service whose registration permits it. Otherwise the request is refused
// before the attestation is verified, so it stays unconsumed.
func TestIncludeSessionIDRequiresRegistrationAndPrincipal(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	authorize := func(service string, permitted bool, token string, principal, sessionID bool) (requestattestation.AuthorizationResponse, error) {
		registration := h.services[service]
		registration.ExposeSessionID = permitted
		return h.authority.AuthorizeAttested(t.Context(), registration, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(f.rewrite), Capability: requestattestation.Capability{Type: "inventory.read", Payload: json.RawMessage(`{"tool":"search"}`)}, IncludePrincipal: principal, IncludeSessionID: sessionID})
	}
	refused := func(result requestattestation.AuthorizationResponse, err error, reason string) {
		t.Helper()
		var refusal *RequestRefusal
		if !errors.As(err, &refusal) || refusal.Reason != reason || result.Allowed || result.Reason != reason || result.Principal != nil || result.Retry {
			t.Fatalf("want refusal %s, got %#v %v", reason, result, err)
		}
	}
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	result, err := authorize("inventory", false, token, true, true)
	refused(result, err, requestattestation.SessionIDNotPermittedReason)
	result, err = authorize("inventory", true, token, false, true)
	refused(result, err, requestattestation.SessionIDRequiresPrincipalReason)
	history, err := h.authority.AuthorizationHistory(t.Context(), store.AuthorizationFilter{HistoryQuery: store.HistoryQuery{Clauses: []store.HistoryClause{{Field: "service", Values: []string{"inventory"}}}, Limit: 10}})
	if err != nil || !strings.Contains(mustJSON(t, history.Items), requestattestation.SessionIDNotPermittedReason) {
		t.Fatalf("refusal not recorded: %#v %v", history, err)
	}

	// The refusals did not consume the attestation: a permitted service can
	// still use it, and the relayed principal carries the inbound session.
	result, err = authorize("inventory", true, token, true, true)
	fingerprint := identity.Fingerprint(h.authority.cfg().FingerprintKey(), "agent-a-session")
	want := requestattestation.VerifiedPrincipal{AgentID: "agent-a", RuntimeID: "agent-runtime", SessionFingerprint: fingerprint, RelayID: "ilekun", SessionID: "agent-a-session"}
	if err != nil || !result.Allowed || result.Retry || result.Principal == nil || *result.Principal != want {
		t.Fatalf("permitted session ID: %#v %v", result, err)
	}
	if retry, err := authorize("inventory", true, token, true, true); err != nil || !retry.Retry || retry.Principal == nil || *retry.Principal != want {
		t.Fatalf("retry session ID: %#v %v", retry, err)
	}
	// Asking for the session ID changes the answer, so it is part of the
	// replay fingerprint.
	if conflict, err := authorize("inventory", true, token, true, false); err != nil || conflict.Allowed || conflict.Reason != "replay_conflict" {
		t.Fatalf("include_session_id outside the replay fingerprint: %#v %v", conflict, err)
	}
	// Without the opt-in a permitted service still gets only the fingerprint.
	plain, err := authorize("inventory", true, h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), true, false)
	if err != nil || !plain.Allowed || plain.Principal == nil || plain.Principal.SessionID != "" || strings.Contains(mustJSON(t, plain), "agent-a-session") {
		t.Fatalf("unrequested session ID: %#v %v", plain, err)
	}
	// A denial never carries a principal.
	denied, err := h.authority.AuthorizeAttested(t.Context(), withExposure(h.services["inventory"]), requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1), Observed: observed(f.rewrite), Capability: requestattestation.Capability{Type: "inventory.read", Payload: json.RawMessage(`{"tool":"other"}`)}, IncludePrincipal: true, IncludeSessionID: true})
	if err != nil || denied.Allowed || denied.Principal != nil {
		t.Fatalf("denial carries principal: %#v %v", denied, err)
	}
}

func TestAuthenticateIncludeSessionID(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	authenticate := func(permitted bool, token string, principal, sessionID bool) (requestattestation.AuthenticationResponse, error) {
		registration := h.services["inventory"]
		registration.ExposeSessionID = permitted
		return h.authority.AuthenticateAttested(t.Context(), registration, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(f.rewrite), IncludePrincipal: principal, IncludeSessionID: sessionID})
	}
	token := h.relay(h.relayKey, "ilekun", "inventory", f.inbound, f.rewrite, h.jti(), f.start+1)
	for _, test := range []struct {
		permitted, principal bool
		reason               string
	}{{false, true, requestattestation.SessionIDNotPermittedReason}, {true, false, requestattestation.SessionIDRequiresPrincipalReason}} {
		result, err := authenticate(test.permitted, token, test.principal, true)
		var refusal *RequestRefusal
		if !errors.As(err, &refusal) || refusal.Reason != test.reason || result.Authenticated || result.Reason != test.reason || result.Principal != nil {
			t.Fatalf("want refusal %s, got %#v %v", test.reason, result, err)
		}
	}
	result, err := authenticate(true, token, true, true)
	if err != nil || !result.Authenticated || result.Principal == nil || result.Principal.SessionID != "agent-a-session" || result.Principal.RelayID != "ilekun" || result.Principal.SessionFingerprint != identity.Fingerprint(h.authority.cfg().FingerprintKey(), "agent-a-session") {
		t.Fatalf("authenticated session ID: %#v %v", result, err)
	}
	if conflict, err := authenticate(true, token, true, false); err != nil || conflict.Authenticated || conflict.Reason != "replay_conflict" {
		t.Fatalf("authentication include_session_id outside the replay fingerprint: %#v %v", conflict, err)
	}
	// A direct attestation carries its own session.
	direct := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), "inventory", f.rewrite, h.jti(), f.start+1)
	if result, err := authenticate(true, direct, true, true); err != nil || !result.Authenticated || result.Principal == nil || result.Principal.SessionID != "agent-a-session" || result.Principal.RelayID != "" {
		t.Fatalf("direct session ID: %#v %v", result, err)
	}
}

func withExposure(service domain.Service) domain.Service {
	service.ExposeSessionID = true
	return service
}

func mustJSON(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// The operator and management edits set expose_session_id only when it is
// supplied; omitting it on an edit keeps the stored value.
func TestRegistrationEditsKeepExposeSessionIDUnlessSupplied(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	on, off := true, false
	token := strings.Repeat("n", 32)
	exposed := func() bool {
		t.Helper()
		service, err := h.store.AuthenticateService(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		return service.ExposeSessionID
	}
	input := RegistrationInput{ID: "new-service", Create: true, Enabled: true, DisplayName: "New service", CallbackOrigin: "https://new.example", ServiceTokens: []string{token}, CallbackToken: strings.Repeat("c", 32)}
	if err := h.authority.SaveRegistration(ctx, "service", input, "operator"); err != nil || exposed() {
		t.Fatalf("create default: exposed=%v err=%v", exposed(), err)
	}
	edit := RegistrationInput{ID: "new-service", Enabled: true, DisplayName: "New service", CallbackOrigin: "https://new.example", ExposeSessionID: &on}
	if err := h.authority.SaveRegistration(ctx, "service", edit, "operator"); err != nil || !exposed() {
		t.Fatalf("operator enable: exposed=%v err=%v", exposed(), err)
	}
	edit.ExposeSessionID = nil
	edit.DisplayName = "Renamed"
	if err := h.authority.SaveRegistration(ctx, "service", edit, "operator"); err != nil || !exposed() {
		t.Fatalf("omitted flag changed it: exposed=%v err=%v", exposed(), err)
	}
	revision := func() int64 {
		t.Helper()
		registration, err := h.authority.ManagedService(ctx, "new-service")
		if err != nil {
			t.Fatal(err)
		}
		return registration.Revision
	}
	name := "Managed"
	if _, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "new-service", ExpectedRevision: revision(), DisplayName: &name}, false, "manager"); err != nil || !exposed() {
		t.Fatalf("management edit without the flag: exposed=%v err=%v", exposed(), err)
	}
	if _, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "new-service", ExpectedRevision: revision(), ExposeSessionID: &off}, false, "manager"); err != nil || exposed() {
		t.Fatalf("management disable: exposed=%v err=%v", exposed(), err)
	}
	created, err := h.authority.SaveManagedService(ctx, ManagementServiceInput{ID: "created-exposed", DisplayName: &name, CallbackOrigin: func() *string { s := "https://created.example"; return &s }(), ExposeSessionID: &on}, true, "manager")
	if err != nil {
		t.Fatal(err)
	}
	if service, err := h.store.AuthenticateService(ctx, created.ServiceToken); err != nil || !service.ExposeSessionID {
		t.Fatalf("management create with the flag: %#v %v", service, err)
	}
}
