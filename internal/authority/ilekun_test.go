package authority

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// ilekunHarness is an authority configured the way Ilekun uses Nebartva: a
// principal issuer, an Ilekun request signer, a relay, an agent with its
// own signer, and the operator channel.
type ilekunHarness struct {
	t          *testing.T
	authority  *Authority
	store      *store.Store
	now        time.Time
	issuerKey  ed25519.PrivateKey
	signerKey  ed25519.PrivateKey
	relayKey   ed25519.PrivateKey
	agentKey   ed25519.PrivateKey
	arkKey     ed25519.PrivateKey
	offKey     ed25519.PrivateKey
	services   map[string]domain.Service
	jtiCounter int
}

func harnessKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("ilekun harness " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func publicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func newIlekunHarness(t *testing.T, mutate func(*config.Config)) *ilekunHarness {
	t.Helper()
	validation := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		var input domain.ValidationRequest
		if json.NewDecoder(request.Body).Decode(&input) != nil {
			http.Error(response, "invalid", http.StatusBadRequest)
			return
		}
		response.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(response).Encode(domain.ValidationResponse{Valid: true, CanonicalType: input.Type, CanonicalPayload: input.Payload, RequestedOption: input.Requested, Display: domain.Display{Title: "Test", Summary: "Test capability"}})
	}))
	t.Cleanup(validation.Close)
	previousTransport := http.DefaultTransport
	http.DefaultTransport = validation.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })

	h := &ilekunHarness{t: t, now: time.Unix(1_788_200_000, 0).UTC(), issuerKey: harnessKey("issuer"), signerKey: harnessKey("signer"), relayKey: harnessKey("relay"), agentKey: harnessKey("agent"), arkKey: harnessKey("ark"), offKey: harnessKey("off"), services: map[string]domain.Service{}}
	service := func(id string) config.ServiceConfig {
		return config.ServiceConfig{ID: id, DisplayName: id, Enabled: true, ServiceTokens: []config.Secret{config.Secret(id + "-service-token-at-least-32-bytes")}, CallbackOrigin: validation.URL, ValidationCallbackToken: config.Secret(id + "-callback-token-at-least-32-bytes")}
	}
	cfg := &config.Config{
		Server:   config.ServerConfig{PublicOrigin: "https://nebartva.example.test"},
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(86400 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "fossil", Enabled: true, PublicKeys: []string{publicKey(h.agentKey)}}},
		PrincipalIssuers: []config.PrincipalIssuerConfig{
			{ID: "ilekun", Enabled: true, PublicKeys: []string{publicKey(h.issuerKey)}, AgentIDPrefix: "ilekun.", RuntimeID: "ilekun"},
			{ID: "off", Enabled: false, PublicKeys: []string{publicKey(h.offKey)}, AgentIDPrefix: "off.", RuntimeID: "off"},
		},
		Services: []config.ServiceConfig{service("ilekun"), service("gostore"), service("scribe"), service("almanac"), service("off-relay")},
		RequestAttestation: &config.RequestAttestationConfig{
			FutureClockSkew:      duration.Duration(5 * time.Second),
			ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("replay-fingerprint-key-32-bytes!"))),
			Signers: []config.RequestSignerConfig{
				{ID: "host-signer", Enabled: true, PublicKeys: []string{publicKey(h.arkKey)}, AllowedRuntimes: []string{"agent-host"}},
				{ID: "ilekun", Enabled: true, AllowRelay: true, PublicKeys: []string{publicKey(h.signerKey), publicKey(h.relayKey)}, AllowedRuntimes: []string{"ilekun"}},
				{ID: "off-relay", Enabled: false, AllowRelay: true, PublicKeys: []string{publicKey(h.offKey)}, AllowedRuntimes: []string{"ilekun"}},
			},
		},
	}
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.Validate(); err != nil && !strings.Contains(err.Error(), "server") && !strings.Contains(err.Error(), "operator") {
		t.Fatalf("harness configuration rejected: %v", err)
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, h.now); err != nil {
		t.Fatal(err)
	}
	h.store = persistent
	h.authority = New(cfg, persistent, &fakeAdapter{}, channel.NewOperator())
	h.authority.now = func() time.Time { return h.now }
	h.authority.identity.Now = func() time.Time { return h.now }
	for _, item := range cfg.Services {
		authenticated, err := persistent.AuthenticateService(t.Context(), item.ServiceTokens[0].Value())
		if err != nil {
			t.Fatal(err)
		}
		h.services[item.ID] = authenticated
	}
	return h
}

func (h *ilekunHarness) jti() string {
	h.jtiCounter++
	return strings.Repeat("j", 20) + "-" + string(rune('a'+h.jtiCounter/26)) + string(rune('a'+h.jtiCounter%26))
}

func (h *ilekunHarness) local(key ed25519.PrivateKey, agentID, runtimeID string, issuedAt, expiresAt int64) string {
	h.t.Helper()
	token, err := nebartvamint.LocalSession(key, nebartvamint.LocalSessionClaims{AgentID: agentID, SessionID: agentID + "-session", RuntimeID: runtimeID, IssuedAt: issuedAt, ExpiresAt: expiresAt})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func (h *ilekunHarness) approval(key ed25519.PrivateKey, agentID, runtimeID string, channel *nebartvamint.Channel) string {
	h.t.Helper()
	token, err := nebartvamint.ApprovalSession(key, nebartvamint.ApprovalSessionClaims{AgentID: agentID, SessionID: agentID + "-session", RuntimeID: runtimeID, IssuedAt: h.now.Unix(), ExpiresAt: h.now.Unix() + 300, ApprovalChannel: channel})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func (h *ilekunHarness) attest(key ed25519.PrivateKey, signerID, assertion, serviceID string, binding nebartvamint.RequestBinding, jti string, issuedAt int64) string {
	h.t.Helper()
	token, err := nebartvamint.RequestAttestation(key, nebartvamint.RequestAttestationClaims{SignerID: signerID, Assertion: assertion, ServiceID: serviceID, Request: binding, JTI: jti, IssuedAt: issuedAt, ExpiresAt: issuedAt + 30})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func (h *ilekunHarness) relay(key ed25519.PrivateKey, relayID, serviceID, inbound string, binding nebartvamint.RequestBinding, jti string, issuedAt int64) string {
	h.t.Helper()
	token, err := nebartvamint.RelayedAttestation(key, nebartvamint.RelayedAttestationClaims{RelayID: relayID, ServiceID: serviceID, Inbound: inbound, Request: binding, JTI: jti, IssuedAt: issuedAt, ExpiresAt: issuedAt + 30})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

// rawJWS signs claims exactly as Nebartva encodes them, without validating
// them first. An empty tokenType produces the legacy {"alg":"EdDSA"} header.
func rawJWS(t *testing.T, key ed25519.PrivateKey, tokenType string, claims any) string {
	t.Helper()
	header := []byte(`{"alg":"EdDSA"}`)
	if tokenType != "" {
		header = []byte(`{"alg":"EdDSA","kid":"` + requestattestation.KeyID(key.Public().(ed25519.PublicKey)) + `","typ":"` + tokenType + `"}`)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func observed(binding nebartvamint.RequestBinding) requestattestation.RequestBinding {
	return requestattestation.RequestBinding{Method: binding.Method, PathQuery: binding.PathQuery, Headers: binding.Headers, BodySHA256: binding.BodySHA256, IdempotencyKey: binding.IdempotencyKey}
}

// grantViaOperator requests a capability with an operator-channel approval
// proof and approves or denies it through the operator API.
func (h *ilekunHarness) grantViaOperator(proof, serviceID, capabilityType string, payload json.RawMessage, approve bool) string {
	h.t.Helper()
	principal, approvalChannel, err := h.authority.VerifyApprovalSession(proof)
	if err != nil {
		h.t.Fatalf("approval proof rejected: %v", err)
	}
	if approvalChannel != (domain.Channel{Adapter: "operator", Target: "ui"}) {
		h.t.Fatalf("channel=%#v", approvalChannel)
	}
	standing := true
	result, err := h.authority.RequestGrant(h.t.Context(), principal, approvalChannel, domain.GrantRequestInput{Purpose: "test", ServiceID: serviceID, Type: capabilityType, Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, "agent", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	if result.State != "pending" || result.NotificationState != "delivered" {
		h.t.Fatalf("operator-channel request not delivered at once: %#v", result)
	}
	pending, err := h.store.PendingNotifications(h.t.Context(), h.now.Add(time.Hour), 0, 50)
	if err != nil || len(pending) != 0 {
		h.t.Fatalf("operator-channel request awaits notification retry: %#v %v", pending, err)
	}
	snapshot, err := h.authority.OperatorSnapshot(h.t.Context())
	if err != nil {
		h.t.Fatal(err)
	}
	nonce := ""
	for _, request := range snapshot.PendingRequests {
		if request["id"] == result.RequestID {
			nonce, _ = request["decision_nonce"].(string)
			if request["agent_id"] != principal.AgentID {
				h.t.Fatalf("snapshot agent=%v", request["agent_id"])
			}
		}
	}
	if nonce == "" {
		h.t.Fatal("operator-channel request missing from the operator snapshot")
	}
	if err := h.authority.OperatorDecide(h.t.Context(), result.RequestID, nonce, "operator", 0, approve, false); err != nil {
		h.t.Fatal(err)
	}
	return result.RequestID
}

func TestIssuerPrincipalProofs(t *testing.T) {
	h := newIlekunHarness(t, nil)
	now := h.now.Unix()

	// Approval proof naming the operator channel.
	principal, approvalChannel, err := h.authority.VerifyApprovalSession(h.approval(h.issuerKey, "ilekun.clover-laptop", "ilekun", &nebartvamint.OperatorChannel))
	if err != nil || principal.AgentID != "ilekun.clover-laptop" || approvalChannel.Adapter != "operator" || approvalChannel.Target != "ui" {
		t.Fatalf("issuer approval proof: %#v %#v %v", principal, approvalChannel, err)
	}
	if principal.SessionFingerprint != identity.Fingerprint(h.authority.cfg().FingerprintKey(), "ilekun.clover-laptop-session") {
		t.Fatal("issuer session fingerprint is not keyed on the session ID")
	}

	// Legacy V1 Agent-Session token.
	legacy, err := nebartvamint.AgentSession(h.issuerKey, nebartvamint.AgentSessionClaims{AgentID: "ilekun.clover-laptop", SessionID: "ilekun.clover-laptop-session", IssuedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	legacyPrincipal, err := h.authority.VerifyAgent(legacy)
	if err != nil || legacyPrincipal.AgentID != "ilekun.clover-laptop" || legacyPrincipal.SessionFingerprint != principal.SessionFingerprint {
		t.Fatalf("issuer legacy token: %#v %v", legacyPrincipal, err)
	}
	longSuffix, err := nebartvamint.AgentSession(h.issuerKey, nebartvamint.AgentSessionClaims{AgentID: "ilekun." + strings.Repeat("a", 64), SessionID: "s", IssuedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.VerifyAgent(longSuffix); err != nil {
		t.Fatalf("64-character suffix rejected: %v", err)
	}

	// Local assertion nested in an Ilekun-signed request attestation.
	binding := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	attestation := h.attest(h.signerKey, "ilekun", h.local(h.issuerKey, "ilekun.clover-laptop", "ilekun", now, now+300), "gostore", binding, h.jti(), now)
	verified, err := h.authority.verifyBoundRequest(t.Context(), "gostore", attestation, observed(binding))
	if err != nil || verified.Principal.AgentID != "ilekun.clover-laptop" || verified.Principal.RuntimeID != "ilekun" {
		t.Fatalf("issuer attestation: %#v %v", verified.Principal, err)
	}

	// Legacy tokens carry no runtime, so the runtime cases do not apply.
	for name, test := range map[string]struct {
		key        ed25519.PrivateKey
		agentID    string
		runtime    string
		skipLegacy bool
	}{
		"wrong runtime":            {h.issuerKey, "ilekun.clover-laptop", "agent-host", true},
		"unknown prefix":           {h.issuerKey, "other.clover-laptop", "ilekun", false},
		"disabled issuer":          {h.offKey, "off.clover-laptop", "off", false},
		"agent key for issued id":  {h.agentKey, "ilekun.clover-laptop", "ilekun", false},
		"issuer key for agent":     {h.issuerKey, "fossil", "ilekun", false},
		"suffix with underscore":   {h.issuerKey, "ilekun.clover_laptop", "ilekun", false},
		"suffix too long":          {h.issuerKey, "ilekun." + strings.Repeat("a", 65), "ilekun", false},
		"other issuer's prefix id": {h.issuerKey, "off.clover-laptop", "ilekun", false},
	} {
		t.Run(name, func(t *testing.T) {
			// Signed without the minting package's checks, so shapes it
			// refuses still reach the verifier.
			approval := rawJWS(t, test.key, requestattestation.ApprovalProofType, requestattestation.ApprovalProofClaims{Version: requestattestation.ApprovalProofVersion, AgentID: test.agentID, SessionID: "s", RuntimeID: test.runtime, IssuedAt: now, ExpiresAt: now + 300, Audience: requestattestation.ApprovalAudience, ApprovalChannel: &domain.Channel{Adapter: "operator", Target: "ui"}})
			if _, _, err := h.authority.VerifyApprovalSession(approval); err == nil {
				t.Fatal("approval proof accepted")
			}
			if !test.skipLegacy {
				if _, err := h.authority.VerifyAgent(rawJWS(t, test.key, "", identity.Claims{AgentID: test.agentID, SessionID: "s", IssuedAt: now})); err == nil {
					t.Fatal("legacy token accepted")
				}
			}
			assertion := rawJWS(t, test.key, requestattestation.LocalAssertionType, requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: test.agentID, SessionID: "s", RuntimeID: test.runtime, IssuedAt: now, ExpiresAt: now + 300, Audience: requestattestation.LocalAudience})
			token := rawJWS(t, h.signerKey, requestattestation.AttestationType, requestattestation.AttestationClaims{Version: requestattestation.AttestationVersion, SignerID: "ilekun", Assertion: assertion, ServiceID: "gostore", Request: observed(binding), JTI: h.jti(), IssuedAt: now, ExpiresAt: now + 30})
			if _, err := h.authority.verifyBoundRequest(t.Context(), "gostore", token, observed(binding)); err == nil {
				t.Fatal("local assertion accepted")
			}
		})
	}

	// The raw signer itself produces tokens the verifier accepts.
	rawLegacy := rawJWS(t, h.issuerKey, "", identity.Claims{AgentID: "ilekun.clover-laptop", SessionID: "s", IssuedAt: now})
	if _, err := h.authority.VerifyAgent(rawLegacy); err != nil {
		t.Fatalf("raw legacy token rejected: %v", err)
	}

	// A disabled issuer reports agent_disabled for legacy tokens.
	disabledLegacy, err := nebartvamint.AgentSession(h.offKey, nebartvamint.AgentSessionClaims{AgentID: "off.clover-laptop", SessionID: "s", IssuedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.authority.VerifyAgent(disabledLegacy); err != identity.ErrDisabled {
		t.Fatalf("disabled issuer legacy error=%v", err)
	}

	// The operator registration API never creates an agent inside an
	// issuer namespace.
	if err := h.authority.SaveRegistration(t.Context(), "agent", RegistrationInput{ID: "ilekun.clover-laptop", Create: true, Enabled: true, PublicKeys: []string{publicKey(h.agentKey)}}, "operator"); err == nil {
		t.Fatal("registration of an issuer agent ID accepted")
	}
	if err := h.authority.SetAgentEnabled(t.Context(), "other.clover-laptop", false, "operator"); err == nil {
		t.Fatal("principal of an unconfigured issuer toggled")
	}
}

func TestOperatorDisablesOneIssuerPrincipal(t *testing.T) {
	h := newIlekunHarness(t, nil)
	now := h.now.Unix()
	binding := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{}`))
	proofs := func(agentID string) []error {
		_, _, approvalErr := h.authority.VerifyApprovalSession(h.approval(h.issuerKey, agentID, "ilekun", &nebartvamint.OperatorChannel))
		legacy, err := nebartvamint.AgentSession(h.issuerKey, nebartvamint.AgentSessionClaims{AgentID: agentID, SessionID: "s", IssuedAt: now})
		if err != nil {
			t.Fatal(err)
		}
		_, legacyErr := h.authority.VerifyAgent(legacy)
		token := h.attest(h.signerKey, "ilekun", h.local(h.issuerKey, agentID, "ilekun", now, now+300), "gostore", binding, h.jti(), now)
		_, localErr := h.authority.verifyBoundRequest(t.Context(), "gostore", token, observed(binding))
		return []error{approvalErr, legacyErr, localErr}
	}
	// A principal that never requested a grant has no row yet; disabling it
	// records one.
	if err := h.authority.SetAgentEnabled(t.Context(), "ilekun.clover-laptop", false, "operator"); err != nil {
		t.Fatal(err)
	}
	for i, err := range proofs("ilekun.clover-laptop") {
		if err == nil {
			t.Fatalf("proof %d of a disabled issuer principal accepted", i)
		}
	}
	if _, err := h.authority.VerifyAgent(func() string {
		token, _ := nebartvamint.AgentSession(h.issuerKey, nebartvamint.AgentSessionClaims{AgentID: "ilekun.clover-laptop", SessionID: "s", IssuedAt: now})
		return token
	}()); err != identity.ErrDisabled {
		t.Fatalf("disabled principal legacy error=%v", err)
	}
	for i, err := range proofs("ilekun.cobalt") {
		if err != nil {
			t.Fatalf("proof %d of another principal rejected: %v", i, err)
		}
	}
	snapshot, err := h.authority.OperatorSnapshot(t.Context())
	if err != nil || len(snapshot.IssuerPrincipals) != 1 || snapshot.IssuerPrincipals[0]["id"] != "ilekun.clover-laptop" || snapshot.IssuerPrincipals[0]["enabled"] != false || snapshot.IssuerPrincipals[0]["issuer_id"] != "ilekun" {
		t.Fatalf("issuer principals=%#v err=%v", snapshot.IssuerPrincipals, err)
	}
	if err := h.authority.SetAgentEnabled(t.Context(), "ilekun.clover-laptop", true, "operator"); err != nil {
		t.Fatal(err)
	}
	for i, err := range proofs("ilekun.clover-laptop") {
		if err != nil {
			t.Fatalf("proof %d of a re-enabled principal rejected: %v", i, err)
		}
	}
	// A disabled principal's later grant requests keep it disabled.
	if err := h.authority.SetAgentEnabled(t.Context(), "ilekun.clover-laptop", false, "operator"); err != nil {
		t.Fatal(err)
	}
	ttl := int64(60)
	if _, err := h.authority.RequestGrant(t.Context(), identity.Principal{AgentID: "ilekun.clover-laptop", SessionFingerprint: "f"}, domain.Channel{Adapter: "operator", Target: "ui"}, domain.GrantRequestInput{Purpose: "p", ServiceID: "gostore", Type: "gostore.read", Payload: json.RawMessage(`{}`), Scope: domain.ScopeSession, TTLSeconds: &ttl}, "agent", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.authority.VerifyApprovalSession(h.approval(h.issuerKey, "ilekun.clover-laptop", "ilekun", &nebartvamint.OperatorChannel)); err == nil {
		t.Fatal("grant request re-enabled a disabled principal")
	}
}

func TestOperatorChannelGrantLifecycle(t *testing.T) {
	h := newIlekunHarness(t, nil)
	now := h.now.Unix()
	payload := json.RawMessage(`{"server":"gostore","access":"read"}`)
	h.grantViaOperator(h.approval(h.issuerKey, "ilekun.clover-laptop", "ilekun", &nebartvamint.OperatorChannel), "ilekun", "ilekun.server", payload, true)

	// The approved grant is keyed on the issuer principal's agent ID.
	binding := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call"}`))
	authorize := func(jti string) requestattestation.AuthorizationResponse {
		token := h.attest(h.signerKey, "ilekun", h.local(h.issuerKey, "ilekun.clover-laptop", "ilekun", now, now+300), "ilekun", binding, jti, now)
		result, err := h.authority.AuthorizeAttested(t.Context(), h.services["ilekun"], requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(binding), Capability: requestattestation.Capability{Type: "ilekun.server", Payload: payload}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	if result := authorize(h.jti()); !result.Allowed || result.Scope != domain.ScopeAgent {
		t.Fatalf("issuer principal not authorized: %#v", result)
	}
	snapshot, err := h.authority.OperatorSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.ActiveGrants) != 1 || snapshot.ActiveGrants[0]["agent_id"] != "ilekun.clover-laptop" {
		t.Fatalf("active grants=%#v", snapshot.ActiveGrants)
	}
	for _, agent := range snapshot.Agents {
		if agent["id"] != "fossil" {
			t.Fatalf("issuer principal listed as an agent registration: %#v", snapshot.Agents)
		}
	}
	if len(snapshot.PrincipalIssuers) != 2 || snapshot.PrincipalIssuers[0]["id"] != "ilekun" || snapshot.PrincipalIssuers[0]["agent_id_prefix"] != "ilekun." || snapshot.PrincipalIssuers[0]["enabled"] != true || snapshot.PrincipalIssuers[0]["active_key_count"] != 1 || snapshot.PrincipalIssuers[1]["enabled"] != false {
		t.Fatalf("principal issuers=%#v", snapshot.PrincipalIssuers)
	}
	history, err := h.authority.AuthorizationHistory(t.Context(), store.AuthorizationFilter{HistoryQuery: store.HistoryQuery{Clauses: []store.HistoryClause{{Field: "agent", Values: []string{"ilekun.clover-laptop"}}}, Limit: 10}})
	if err != nil || len(history.Items) != 1 {
		t.Fatalf("history=%#v err=%v", history, err)
	}

	// A denied operator-channel request creates no grant.
	h.grantViaOperator(h.approval(h.issuerKey, "ilekun.cobalt", "ilekun", &nebartvamint.OperatorChannel), "ilekun", "ilekun.server", payload, false)
	token := h.attest(h.signerKey, "ilekun", h.local(h.issuerKey, "ilekun.cobalt", "ilekun", now, now+300), "ilekun", binding, h.jti(), now)
	denied, err := h.authority.AuthorizeAttested(t.Context(), h.services["ilekun"], requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: observed(binding), Capability: requestattestation.Capability{Type: "ilekun.server", Payload: payload}})
	if err != nil || denied.Allowed {
		t.Fatalf("denied request authorized: %#v %v", denied, err)
	}

	// A registered agent may also name the operator channel.
	h.grantViaOperator(h.approval(h.agentKey, "fossil", "agent-host", &nebartvamint.OperatorChannel), "gostore", "gostore.read", json.RawMessage(`{}`), true)

	// An operator-channel request that nobody decides expires through
	// maintenance like any other, with nothing to settle in a channel.
	ttl := int64(3600)
	late, err := h.authority.RequestGrant(t.Context(), identity.Principal{AgentID: "ilekun.late", SessionFingerprint: "f"}, domain.Channel{Adapter: "operator", Target: "ui"}, domain.GrantRequestInput{Purpose: "late", ServiceID: "gostore", Type: "gostore.read", Payload: json.RawMessage(`{"late":true}`), Scope: domain.ScopeSession, TTLSeconds: &ttl}, "agent", nil)
	if err != nil || late.NotificationState != "delivered" {
		t.Fatalf("late request=%#v err=%v", late, err)
	}
	feed, err := h.authority.ApprovalRead(t.Context(), "reader")
	if err != nil || len(feed.Items) != 1 || feed.Items[0].AgentID != "ilekun.late" || feed.Items[0].OriginChannel != nil {
		t.Fatalf("approval feed=%#v err=%v", feed, err)
	}
	h.now = h.now.Add(25 * time.Hour)
	h.authority.RunMaintenance(t.Context())
	expired, err := h.store.Request(t.Context(), late.RequestID)
	if err != nil || expired.Status != "expired" {
		t.Fatalf("expired request=%#v err=%v", expired, err)
	}

	// Only the exact operator target is accepted in a signed proof.
	for _, bad := range []nebartvamint.Channel{{Adapter: "operator", Target: "chat"}, {Adapter: "operator"}} {
		claims := requestattestation.ApprovalProofClaims{Version: requestattestation.ApprovalProofVersion, AgentID: "ilekun.clover-laptop", SessionID: "s", RuntimeID: "ilekun", IssuedAt: now, ExpiresAt: now + 60, Audience: requestattestation.ApprovalAudience, ApprovalChannel: &domain.Channel{Adapter: bad.Adapter, Target: bad.Target}}
		if requestattestation.ValidateApprovalProofClaims(claims) == nil {
			t.Fatalf("channel %#v accepted", bad)
		}
	}
}

func TestOperatorChannelRequiresRegisteredAdapter(t *testing.T) {
	h := newIlekunHarness(t, nil)
	withoutOperator := New(h.authority.cfg(), h.store, &fakeAdapter{})
	withoutOperator.now = h.authority.now
	ttl := int64(60)
	_, err := withoutOperator.RequestGrant(t.Context(), identity.Principal{AgentID: "fossil", SessionFingerprint: "f"}, domain.Channel{Adapter: "operator", Target: "ui"}, domain.GrantRequestInput{Purpose: "p", ServiceID: "gostore", Type: "gostore.read", Payload: json.RawMessage(`{}`), Scope: domain.ScopeSession, TTLSeconds: &ttl}, "agent", nil)
	if err == nil || err.Error() != "approval_channel_required" {
		t.Fatalf("unregistered operator adapter error=%v", err)
	}
}
