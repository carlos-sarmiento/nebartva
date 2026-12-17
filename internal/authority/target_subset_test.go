package authority

import (
	"encoding/json"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestAuthorizeAttestedTargetSubset(t *testing.T) {
	h := newCoverageHarness(t)
	payload := json.RawMessage(`{"resource":["docs","inventory"]}`)
	hour := int64(3600)
	requested := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &hour}
	standing := false
	request, _, err := h.store.CreateRequest(t.Context(), store.CreateRequestParams{
		Principal: h.principal, Service: h.service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "targets", Type: "canary.read", Payload: payload, Scope: requested.Scope, Standing: &standing, TTLSeconds: requested.TTLSeconds},
		RawPayload: payload, Requested: requested, CanonicalPayload: payload,
		Validation:    domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: payload, RequestedOption: requested, Display: domain.Display{Title: "Canary", Summary: "Read"}},
		DecisionNonce: "targets-nonce", Now: h.now, LifetimeSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := h.store.Decide(t.Context(), request.ID, "targets-nonce", "approver", requested, true, h.now)
	if err != nil || grant == nil {
		t.Fatalf("grant=%#v err=%v", grant, err)
	}
	ask := func(jti, requestedPayload string, subset bool) requestattestation.AuthorizationResponse {
		t.Helper()
		response, err := h.authority.AuthorizeAttested(t.Context(), h.service, requestattestation.AuthorizationRequest{
			Version: requestattestation.AuthorizationVersion, Attestation: h.attestation(jti), Observed: coverageBinding,
			Capability: requestattestation.Capability{Type: "canary.read", Payload: json.RawMessage(requestedPayload), AllowTargetSubset: subset},
		})
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	if response := ask("target-subset-exact-only-0001", `{"resource":["inventory"]}`, false); response.Allowed || response.Reason != "no_matching_grant" {
		t.Fatalf("subset matched without the opt-in: %#v", response)
	}
	if response := ask("target-subset-opted-in-00001", `{ "resource" : [ "inventory" ] }`, true); !response.Allowed || response.GrantID != grant.ID {
		t.Fatalf("opted-in subset=%#v want grant %s", response, grant.ID)
	}
	if response := ask("target-subset-third-0000001", `{"resource":["weather"]}`, true); response.Allowed {
		t.Fatalf("third target allowed: %#v", response)
	}
	// The opt-in is part of the replay fingerprint: the same jti with the
	// flag flipped is a conflict, not a retry.
	if response := ask("target-subset-opted-in-00001", `{"resource":["inventory"]}`, false); response.Allowed || response.Reason != "replay_conflict" {
		t.Fatalf("flipped opt-in on a used jti=%#v", response)
	}
	if response := ask("target-subset-array-0000001", `["inventory"]`, true); response.Allowed || response.Reason != "request_attestation_invalid" {
		t.Fatalf("array payload with opt-in=%#v", response)
	}
}
