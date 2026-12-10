package authority

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// serviceToken signs a service attestation the way Binder does.
func serviceToken(t *testing.T, key *mldsa.PrivateKey, principalID, audience string, binding nebartvamint.RequestBinding, jti string, issuedAt int64) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": requestattestation.ServiceAlgorithm, "kid": requestattestation.ServiceKeyID(key.PublicKey()), "typ": requestattestation.ServiceAttestationType})
	payload, err := json.Marshal(requestattestation.ServiceClaims{Version: requestattestation.ServiceAttestationVersion, IdentityID: principalID, ServiceID: audience, Request: observed(binding), JTI: jti, IssuedAt: issuedAt, ExpiresAt: issuedAt + 30})
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	signature, err := key.Sign(nil, []byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func serviceKey(t *testing.T, name string) *mldsa.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("service identity " + name))
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encodedServiceKey(key *mldsa.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
}

// grantCall is the binding of a service identity grant request to Nebartva.
func grantCall(body string) nebartvamint.RequestBinding {
	return nebartvamint.NewBinding("POST", "/v1/service-identity/grant-requests", "application/json", "", []byte(body))
}

// enrolledSzemle enrolls scribe's service identity with key and returns its
// verified principal for one grant request.
func enrolledSzemle(t *testing.T, h *ilekunHarness, key *mldsa.PrivateKey) identity.Principal {
	t.Helper()
	enrolled, err := h.authority.EnrollServiceIdentity(t.Context(), h.services["scribe"], []string{encodedServiceKey(key)})
	if err != nil || !enrolled.ServiceIdentity.Enabled || enrolled.ServiceIdentity.EnrolledBy != store.EnrolledBySelf || enrolled.ServiceIdentity.ID != "service.scribe" {
		t.Fatalf("enroll=%#v err=%v", enrolled, err)
	}
	call := grantCall("{}")
	principal, err := h.authority.AuthenticateServiceIdentity(t.Context(), h.services["scribe"], serviceToken(t, key, "service.scribe", requestattestation.AuthorityServiceID, call, h.jti(), h.now.Unix()), observed(call))
	if err != nil || principal.AgentID != "service.scribe" {
		t.Fatalf("principal=%#v err=%v", principal, err)
	}
	return principal
}

func approveStanding(t *testing.T, h *ilekunHarness, requestID string) {
	t.Helper()
	snapshot, err := h.authority.OperatorSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, pending := range snapshot.PendingRequests {
		if pending["id"] != requestID {
			continue
		}
		options, _ := pending["options"].([]domain.Option)
		if len(options) != 1 || options[0] != (domain.Option{Scope: domain.ScopeAgent, Standing: true}) || pending["owner_kind"] != store.OwnerService {
			t.Fatalf("service identity options=%#v", pending)
		}
		nonce, _ := pending["decision_nonce"].(string)
		if err := h.authority.OperatorDecide(t.Context(), requestID, nonce, "operator", 0, true, false); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatalf("request %s not pending", requestID)
}

func TestServiceIdentityEnrollsRequestsAGrantAndIsAuthorized(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	key := serviceKey(t, "scribe")
	principal := enrolledSzemle(t, h, key)

	request, err := h.authority.RequestServiceIdentityGrant(ctx, principal, ServiceIdentityGrantInput{Purpose: "read calendars", ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`)})
	if err != nil || request.State != "pending" {
		t.Fatalf("request=%#v err=%v", request, err)
	}
	approveStanding(t, h, request.RequestID)
	status, err := h.authority.ServiceIdentityRequestStatus(ctx, principal, request.RequestID)
	if err != nil || status.State != "approved" || status.GrantID == "" || !status.GrantActive {
		t.Fatalf("status=%#v err=%v", status, err)
	}
	// Another identity, or an agent, cannot read it.
	if _, err := h.authority.ServiceIdentityRequestStatus(ctx, identity.Principal{AgentID: "service.almanac"}, request.RequestID); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("foreign status err=%v", err)
	}

	// The destination service checks the standing agent grant.
	call := nebartvamint.NewBinding("POST", "/v1/read", "application/json", "", []byte(`{}`))
	authorize := func(token string) requestattestation.AuthorizationResponse {
		t.Helper()
		response, err := h.authority.AuthorizeAttested(ctx, h.services["gostore"], requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(call), Capability: requestattestation.Capability{Type: "gostore.access", Payload: json.RawMessage(`{}`)}, IncludePrincipal: true})
		if err != nil {
			t.Fatal(err)
		}
		return response
	}
	allowed := authorize(serviceToken(t, key, "service.scribe", "gostore", call, h.jti(), h.now.Unix()))
	if !allowed.Allowed || allowed.Principal == nil || allowed.Principal.AgentID != "service.scribe" || allowed.Principal.RuntimeID != "service" || allowed.Principal.SessionID != "" {
		t.Fatalf("authorization=%#v", allowed)
	}

	// Disabling takes effect on the next request, and enrollment never
	// re-enables what an operator disabled.
	current, _ := h.authority.ServiceIdentity(ctx, "service.scribe")
	disabled := false
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", ExpectedETag: current.ETag, Enabled: &disabled}, false, "human", "operator"); err != nil {
		t.Fatal(err)
	}
	if refused := authorize(serviceToken(t, key, "service.scribe", "gostore", call, h.jti(), h.now.Unix())); refused.Allowed {
		t.Fatalf("disabled identity=%#v", refused)
	}
	again, err := h.authority.EnrollServiceIdentity(ctx, h.services["scribe"], []string{encodedServiceKey(key)})
	if err != nil || again.ServiceIdentity.Enabled || again.Created {
		t.Fatalf("re-enroll=%#v err=%v", again, err)
	}
}

func TestServiceIdentitiesHoldStandingGrantsOnly(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	principal := enrolledSzemle(t, h, serviceKey(t, "scribe"))
	no, ttl := false, int64(60)
	for name, input := range map[string]ServiceIdentityGrantInput{
		"session scope": {ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`), Scope: domain.ScopeSession},
		"not standing":  {ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`), Standing: &no},
		"finite ttl":    {ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`), TTLSeconds: &ttl},
	} {
		if _, err := h.authority.RequestServiceIdentityGrant(ctx, principal, input); !errors.Is(err, store.ErrServiceIdentityStandingOnly) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	// The agent path refuses a service identity outright.
	standing := true
	if _, err := h.authority.RequestGrant(ctx, principal, domain.Channel{Adapter: "operator", Target: "ui"}, domain.GrantRequestInput{Purpose: "x", ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`), Scope: domain.ScopeAgent, Standing: &standing}, "agent", nil); !errors.Is(err, ErrServiceIdentityHTTPOnly) {
		t.Fatalf("agent path err=%v", err)
	}
	// Even the operator cannot approve a finite grant for it.
	request, err := h.authority.RequestServiceIdentityGrant(ctx, principal, ServiceIdentityGrantInput{Purpose: "x", ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	stored, err := h.store.Request(ctx, request.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.store.DecideOperator(ctx, request.RequestID, "", "operator", domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}, true, false, h.now); err == nil {
		t.Fatalf("finite approval of %#v accepted", stored)
	}
}

func TestServiceIdentitiesAreRefusedOnMCP(t *testing.T) {
	h := newIlekunHarness(t, nil)
	key := serviceKey(t, "scribe")
	enrolledSzemle(t, h, key)
	call := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{}`))
	if _, err := h.authority.AuthenticateAuthorityRequest(t.Context(), serviceToken(t, key, "service.scribe", requestattestation.AuthorityServiceID, call, h.jti(), h.now.Unix()), observed(call)); !errors.Is(err, ErrServiceIdentityHTTPOnly) {
		t.Fatalf("authority MCP err=%v", err)
	}
}

func TestServiceIdentityAttestationMustMatchTheService(t *testing.T) {
	h := newIlekunHarness(t, nil)
	key := serviceKey(t, "scribe")
	enrolledSzemle(t, h, key)
	call := grantCall("{}")
	// scribe's token presented with almanac's bearer token.
	if _, err := h.authority.AuthenticateServiceIdentity(t.Context(), h.services["almanac"], serviceToken(t, key, "service.scribe", requestattestation.AuthorityServiceID, call, h.jti(), h.now.Unix()), observed(call)); !errors.Is(err, ErrServiceIdentityMismatch) {
		t.Fatalf("mismatch err=%v", err)
	}
	// Signed for a resource service, not Nebartva.
	if _, err := h.authority.AuthenticateServiceIdentity(t.Context(), h.services["scribe"], serviceToken(t, key, "service.scribe", "gostore", call, h.jti(), h.now.Unix()), observed(call)); err == nil {
		t.Fatal("other audience accepted")
	}
}

func TestArchivingAServiceStopsItsIdentity(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	principal := enrolledSzemle(t, h, serviceKey(t, "scribe"))
	request, err := h.authority.RequestServiceIdentityGrant(ctx, principal, ServiceIdentityGrantInput{Purpose: "x", ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	approveStanding(t, h, request.RequestID)
	service, err := h.store.ServiceRegistration(ctx, "scribe")
	if err != nil {
		t.Fatal(err)
	}
	result, err := h.authority.ManageServiceLifecycle(ctx, "archive", "scribe", service.Revision, "fossil")
	if err != nil || result["revoked_grants"] != 1 {
		t.Fatalf("archive=%#v err=%v", result, err)
	}
	identity, err := h.authority.ServiceIdentity(ctx, "service.scribe")
	if err != nil || identity.Enabled {
		t.Fatalf("identity=%#v err=%v", identity, err)
	}
}

func TestReEnrollingANewKeyRevokesGrants(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	first, second := serviceKey(t, "one"), serviceKey(t, "two")
	principal := enrolledSzemle(t, h, first)
	request, err := h.authority.RequestServiceIdentityGrant(ctx, principal, ServiceIdentityGrantInput{Purpose: "x", ServiceID: "gostore", Type: "gostore.access", Payload: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	approveStanding(t, h, request.RequestID)
	same, err := h.authority.EnrollServiceIdentity(ctx, h.services["scribe"], []string{encodedServiceKey(first)})
	if err != nil || same.RevokedGrants != 0 || same.Created {
		t.Fatalf("same keys=%#v err=%v", same, err)
	}
	rotated, err := h.authority.EnrollServiceIdentity(ctx, h.services["scribe"], []string{encodedServiceKey(second)})
	if err != nil || rotated.RevokedGrants != 1 || len(rotated.KeyIDs) != 1 {
		t.Fatalf("rotated=%#v err=%v", rotated, err)
	}
	// The management service cannot enroll.
	if _, err := h.authority.EnrollServiceIdentity(ctx, domain.Service{ID: domain.ManagementServiceID}, []string{encodedServiceKey(first)}); !errors.Is(err, store.ErrServiceNotEnrollable) {
		t.Fatalf("management enroll err=%v", err)
	}
}

func TestServiceIdentityRegistrationIsValidated(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	key := encodedServiceKey(serviceKey(t, "scribe"))
	for name, input := range map[string]ServiceIdentityInput{
		"not a service ID":  {ID: "binder", PublicKeys: []string{key}},
		"issuer-shaped ID":  {ID: "ilekun.binder", PublicKeys: []string{key}},
		"no keys":           {ID: "service.scribe", PublicKeys: []string{}},
		"Ed25519 key":       {ID: "service.scribe", PublicKeys: []string{publicKey(h.agentKey)}},
		"uppercase in name": {ID: "service.Binder", PublicKeys: []string{key}},
	} {
		if _, err := h.authority.SaveServiceIdentity(ctx, input, true, "human", "operator"); err == nil {
			t.Errorf("%s: saved", name)
		}
	}
	// Management creation follows the self-enrollment rules: the backing
	// service must be registered, not reserved, and not archived.
	for name, id := range map[string]string{
		"unregistered service": "service.binder",
		"management service":   "service." + domain.ManagementServiceID,
		"authority service":    "service." + domain.AuthorityServiceID,
	} {
		if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: id, PublicKeys: []string{key}}, true, "human", "operator"); !errors.Is(err, store.ErrServiceNotEnrollable) {
			t.Errorf("%s: err=%v", name, err)
		}
	}
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", PublicKeys: []string{key}}, true, "human", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", PublicKeys: []string{key}}, true, "human", "operator"); err == nil {
		t.Fatal("duplicate created")
	}
	current, _ := h.authority.ServiceIdentity(ctx, "service.scribe")
	if err := h.authority.DeleteServiceIdentity(ctx, "service.scribe", current.ETag, "human", "operator"); err == nil {
		t.Fatal("deleted an enabled service identity")
	}
	// Archiving the backing service disables the identity, and it stays
	// disabled: neither management nor the console can re-enable it.
	service, err := h.store.ServiceRegistration(ctx, "scribe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.ManageServiceLifecycle(ctx, "archive", "scribe", service.Revision, "fossil"); err != nil {
		t.Fatal(err)
	}
	current, _ = h.authority.ServiceIdentity(ctx, "service.scribe")
	enabled := true
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", ExpectedETag: current.ETag, Enabled: &enabled}, false, "human", "operator"); !errors.Is(err, store.ErrServiceNotEnrollable) {
		t.Fatalf("re-enable under an archived service: %v", err)
	}
	disabled := false
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", ExpectedETag: current.ETag, Enabled: &disabled}, false, "human", "operator"); err != nil {
		t.Fatalf("keeping it disabled: %v", err)
	}
}

// A service identity's session ID is synthetic and never disclosed. A service
// whose registration does allow expose_session_id still gets a refusal from
// both endpoints, with no session ID and no principal, and the attestation is
// not consumed. The refusal is service_identity_http_only, the same code that
// refuses a service identity on an MCP path, because that is what the caller
// must do instead: use the service's HTTP API, which needs no session ID.
func TestServiceIdentitySessionIDIsNeverDisclosed(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	key := serviceKey(t, "scribe")
	if _, err := h.authority.SaveServiceIdentity(ctx, ServiceIdentityInput{ID: "service.scribe", PublicKeys: []string{encodedServiceKey(key)}}, true, "human", "operator"); err != nil {
		t.Fatal(err)
	}
	service := h.services["gostore"]
	service.ExposeSessionID = true
	call := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call"}`))
	token := serviceToken(t, key, "service.scribe", "gostore", call, h.jti(), h.now.Unix())

	authorization, err := h.authority.AuthorizeAttested(ctx, service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(call), Capability: requestattestation.Capability{Type: "gostore.access", Payload: json.RawMessage(`{}`)}, IncludePrincipal: true, IncludeSessionID: true})
	var refusal *RequestRefusal
	if !errors.As(err, &refusal) || refusal.Reason != requestattestation.ServiceIdentityHTTPOnlyReason || authorization.Allowed || authorization.Reason != requestattestation.ServiceIdentityHTTPOnlyReason || authorization.Retry || authorization.Principal != nil {
		t.Fatalf("authorize with include_session_id=%#v err=%v", authorization, err)
	}
	authentication, err := h.authority.AuthenticateAttested(ctx, service, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(call), IncludePrincipal: true, IncludeSessionID: true})
	if !errors.As(err, &refusal) || refusal.Reason != requestattestation.ServiceIdentityHTTPOnlyReason || authentication.Authenticated || authentication.Reason != requestattestation.ServiceIdentityHTTPOnlyReason || authentication.Retry || authentication.Principal != nil {
		t.Fatalf("authenticate with include_session_id=%#v err=%v", authentication, err)
	}

	// Neither refusal consumed the attestation: the same token still
	// authenticates without the opt-in, and the principal carries no session ID.
	// Only the replay store can prove this; the refusals' retry flag is derived
	// from a claim that never happened.
	authentication, err = h.authority.AuthenticateAttested(ctx, service, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: observed(call), IncludePrincipal: true})
	if err != nil || !authentication.Authenticated || authentication.Principal == nil || authentication.Principal.AgentID != "service.scribe" || authentication.Principal.SessionID != "" {
		t.Fatalf("authenticate without include_session_id=%#v err=%v", authentication, err)
	}

	// A registration that does not expose session IDs is still refused the
	// ordinary way, so the service-identity rule widened nothing.
	closed := h.services["gostore"]
	closed.ExposeSessionID = false
	if _, err := h.authority.AuthorizeAttested(ctx, closed, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(call), Capability: requestattestation.Capability{Type: "gostore.access", Payload: json.RawMessage(`{}`)}, IncludePrincipal: true, IncludeSessionID: true}); !errors.As(err, &refusal) || refusal.Reason != requestattestation.SessionIDNotPermittedReason {
		t.Fatalf("authorize without expose_session_id: err=%v", err)
	}
	// Agent attestations keep the opt-in on a permitting registration.
	agentToken := h.attest(h.arkKey, "host-signer", h.local(h.agentKey, "fossil", "agent-host", h.now.Unix(), h.now.Unix()+300), "gostore", call, h.jti(), h.now.Unix())
	agent, err := h.authority.AuthenticateAttested(ctx, service, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: agentToken, Observed: observed(call), IncludePrincipal: true, IncludeSessionID: true})
	if err != nil || !agent.Authenticated || agent.Principal == nil || agent.Principal.SessionID != "fossil-session" {
		t.Fatalf("agent authenticate with include_session_id=%#v err=%v", agent, err)
	}
}

// A forged service attestation gains nothing from the verification that now
// decides a real service identity's answer: with include_session_id it is
// refused exactly as before, session_id_not_permitted from both endpoints,
// and never authenticated or allowed.
func TestForgedServiceIdentitySessionIDRefusalIsUnchanged(t *testing.T) {
	h := newIlekunHarness(t, nil)
	ctx := t.Context()
	service := h.services["gostore"]
	service.ExposeSessionID = true
	call := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":4,"method":"tools/call"}`))
	// Signed by a key nobody registered as service.scribe's: the header still
	// claims the service type, which is all the refusal used to read.
	forged := serviceToken(t, serviceKey(t, "impostor"), "service.scribe", "gostore", call, h.jti(), h.now.Unix())
	var refusal *RequestRefusal
	authorization, err := h.authority.AuthorizeAttested(ctx, service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: forged, Observed: observed(call), Capability: requestattestation.Capability{Type: "gostore.access", Payload: json.RawMessage(`{}`)}, IncludePrincipal: true, IncludeSessionID: true})
	if !errors.As(err, &refusal) || refusal.Reason != requestattestation.SessionIDNotPermittedReason || authorization.Allowed || authorization.Principal != nil {
		t.Fatalf("forged authorize with include_session_id=%#v err=%v", authorization, err)
	}
	authentication, err := h.authority.AuthenticateAttested(ctx, service, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: forged, Observed: observed(call), IncludePrincipal: true, IncludeSessionID: true})
	if !errors.As(err, &refusal) || refusal.Reason != requestattestation.SessionIDNotPermittedReason || authentication.Authenticated || authentication.Principal != nil {
		t.Fatalf("forged authenticate with include_session_id=%#v err=%v", authentication, err)
	}
}
