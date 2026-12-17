package authority

import (
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

func TestServiceRegisteredAfterStartupNeedsNoSignerChanges(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	input := RegistrationInput{ID: "new-service", Create: true, Enabled: true, DisplayName: "New service", CallbackOrigin: "https://new.example", ServiceTokens: []string{strings.Repeat("n", 32)}, CallbackToken: strings.Repeat("c", 32)}
	if err := h.authority.SaveRegistration(ctx, "service", input, "operator"); err != nil {
		t.Fatal(err)
	}
	service, err := h.store.AuthenticateService(ctx, input.ServiceTokens[0])
	if err != nil {
		t.Fatal(err)
	}
	binding := nebartvamint.RequestBinding{Method: "POST", PathQuery: "/mcp", Headers: map[string]string{}, BodySHA256: requestattestation.BodyDigest(nil)}
	now := h.now.Unix()
	assertion := h.local(h.agentKey, "agent-a", "agent-runtime", now, now+300)
	token := h.attest(h.arkKey, "host-signer", assertion, service.ID, binding, h.jti(), now)
	response, err := h.authority.AuthenticateAttested(ctx, service, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(binding)})
	if err != nil || !response.Authenticated {
		t.Fatalf("new service rejected by existing signer: %#v %v", response, err)
	}
	token = h.attest(h.arkKey, "host-signer", assertion, service.ID, binding, h.jti(), now)
	decision, err := h.authority.AuthorizeAttested(ctx, service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(binding), Capability: requestattestation.Capability{Type: "new.access", Payload: []byte(`{"resource":"new"}`), Scope: domain.ScopeSession}})
	if err != nil || decision.Allowed || decision.Reason != "no_matching_grant" {
		t.Fatalf("signing bypassed grants: %#v %v", decision, err)
	}
	material, err := h.authority.serviceMaterial(ctx, service.ID)
	if err != nil || material.ValidationCallbackToken.Value() != input.CallbackToken {
		t.Fatalf("database callback unavailable: %v", err)
	}
	if err := h.authority.SetServiceEnabled(ctx, service.ID, false, "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.store.AuthenticateService(ctx, input.ServiceTokens[0]); err == nil {
		t.Fatal("disabled database service authenticated")
	}
	if _, err := h.store.Service(ctx, "unknown"); err == nil {
		t.Fatal("unknown service resolved")
	}
}

func TestCallbackMaterialNeverFallsBackToYAML(t *testing.T) {
	h := newIlekunHarness(t, nil)
	h.authority.cfg().Services = append(h.authority.cfg().Services, config.ServiceConfig{ID: "yaml-only", ValidationCallbackToken: "secret"})
	if _, err := h.authority.serviceMaterial(t.Context(), "yaml-only"); err == nil {
		t.Fatal("callback material fell back to YAML")
	}
}
