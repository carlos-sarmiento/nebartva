package authority

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

// include_principal_on_denial returns the verified principal on a denial,
// only to a relay service whose registration permits it.
func TestIncludePrincipalOnDenialIsRelayOnlyAndOptIn(t *testing.T) {
	f := newRelayFixture(t)
	h := f.h
	h.now = time.Unix(f.start+2, 0).UTC()
	authorize := func(service string, permitted bool, token string, principal, onDenial bool) (requestattestation.AuthorizationResponse, error) {
		registration := h.services[service]
		registration.ExposePrincipalOnDenial = permitted
		return h.authority.AuthorizeAttested(t.Context(), registration, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(f.rewrite), Capability: requestattestation.Capability{Type: "ilekun.unknown", Payload: json.RawMessage(`{"server":"none"}`)}, IncludePrincipal: principal, IncludePrincipalOnDenial: onDenial})
	}
	direct := func(service string) string {
		return h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "agent-a", "agent-runtime", f.start-10, f.start+290), service, f.rewrite, h.jti(), f.start+1)
	}
	refused := func(result requestattestation.AuthorizationResponse, err error, reason string) {
		t.Helper()
		var refusal *RequestRefusal
		if !errors.As(err, &refusal) || refusal.Reason != reason || result.Allowed || result.Reason != reason || result.Principal != nil {
			t.Fatalf("want refusal %s, got %#v %v", reason, result, err)
		}
	}
	token := direct("ilekun")
	result, err := authorize("ilekun", false, token, true, true)
	refused(result, err, requestattestation.PrincipalOnDenialNotPermittedReason)
	result, err = authorize("ilekun", true, token, false, true)
	refused(result, err, requestattestation.PrincipalOnDenialRequiresPrincipalReason)
	// inventory is not a relay signer, so its registration flag does not help.
	result, err = authorize("inventory", true, direct("inventory"), true, true)
	refused(result, err, requestattestation.PrincipalOnDenialNotPermittedReason)

	// The refusals did not consume the attestation.
	result, err = authorize("ilekun", true, token, true, true)
	want := requestattestation.VerifiedPrincipal{AgentID: "agent-a", RuntimeID: "agent-runtime", SessionFingerprint: identity.Fingerprint(h.authority.cfg().FingerprintKey(), "agent-a-session")}
	if err != nil || result.Allowed || result.Reason != "no_matching_grant" || result.Principal == nil || *result.Principal != want {
		t.Fatalf("denial principal: %#v %v", result, err)
	}
	// The opt-in is part of the replay fingerprint.
	if conflict, err := authorize("ilekun", true, token, true, false); err != nil || conflict.Reason != "replay_conflict" {
		t.Fatalf("include_principal_on_denial outside the fingerprint: %#v %v", conflict, err)
	}
	// Without the opt-in a denial still carries no principal.
	plain, err := authorize("ilekun", true, direct("ilekun"), true, false)
	if err != nil || plain.Allowed || plain.Principal != nil || strings.Contains(mustJSON(t, plain), "principal") {
		t.Fatalf("denial without opt-in: %#v %v", plain, err)
	}
	// A denial before verification has no principal to return.
	broken, err := authorize("ilekun", true, "not.an.attestation", true, true)
	if err != nil || broken.Allowed || broken.Principal != nil {
		t.Fatalf("unverified denial: %#v %v", broken, err)
	}
}

func TestPrincipalOnDenialRegistrationRequiresRelay(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	on := true
	for _, id := range []string{"inventory", "ilekun"} {
		registration, err := h.authority.ManagedService(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		err = h.authority.SaveRegistration(ctx, "service", RegistrationInput{ID: id, Enabled: true, DisplayName: registration.DisplayName, CallbackOrigin: registration.CallbackOrigin, ExposePrincipalOnDenial: &on}, "operator")
		service, _ := h.store.Service(ctx, id)
		switch id {
		case "inventory":
			if err == nil || err.Error() != "principal_on_denial_requires_relay" || service.ExposePrincipalOnDenial {
				t.Fatalf("non-relay accepted: %v %#v", err, service)
			}
		case "ilekun":
			if err != nil || !service.ExposePrincipalOnDenial {
				t.Fatalf("relay refused: %v %#v", err, service)
			}
		}
	}
}
