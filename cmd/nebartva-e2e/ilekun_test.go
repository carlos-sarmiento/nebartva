package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/httpapi"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

const (
	e2eOperatorHost    = "nebartva.example.test"
	e2eOperatorOrigin  = "https://nebartva.example.test"
	e2eOperatorSubject = "00000000-0000-7000-8000-000000000001"
	e2eOperatorIssuer  = "https://id.example.test"
)

// ilekunScenario runs the real authority HTTP listeners and the E2E resource
// service in process, with tokens minted by pkg/nebartvamint the way Ilekun
// mints them.
type ilekunScenario struct {
	t         *testing.T
	client    *http.Client
	public    *httptest.Server
	service   *httptest.Server
	e2e       *httptest.Server
	issuerKey ed25519.PrivateKey
	signerKey ed25519.PrivateKey
	relayKey  ed25519.PrivateKey
	agentKey  ed25519.PrivateKey
	arkKey    ed25519.PrivateKey
	tokens    map[string]string
}

func scenarioKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("nebartva-e2e ilekun " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func scenarioPublicKey(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func newIlekunScenario(t *testing.T) *ilekunScenario {
	t.Helper()
	s := &ilekunScenario{t: t, issuerKey: scenarioKey("issuer"), signerKey: scenarioKey("signer"), relayKey: scenarioKey("relay"), agentKey: scenarioKey("agent"), arkKey: scenarioKey("ark"), tokens: map[string]string{}}
	for _, id := range []string{"e2e", "ilekun"} {
		s.tokens[id] = id + "-service-token-at-least-32-bytes"
		s.tokens[id+"-callback"] = id + "-callback-token-at-least-32-bytes"
	}

	// The E2E service, with the production header limit.
	e2eService := &e2eService{validation: map[string]bool{tokenHash(s.tokens["e2e-callback"]): true}}
	s.e2e = httptest.NewUnstartedServer(e2eService.handler())
	s.e2e.Config.MaxHeaderBytes = maximumHeaderBytes
	s.e2e.StartTLS()
	t.Cleanup(s.e2e.Close)
	s.client = s.e2e.Client()
	// Every httptest TLS server shares one certificate, so the authority's
	// validation client trusts the E2E service through this transport.
	previousTransport := http.DefaultTransport
	http.DefaultTransport = s.client.Transport
	t.Cleanup(func() { http.DefaultTransport = previousTransport })

	service := func(id, callbackOrigin string) config.ServiceConfig {
		return config.ServiceConfig{ID: id, DisplayName: id, Enabled: true, ServiceTokens: []config.Secret{config.Secret(s.tokens[id])}, CallbackOrigin: callbackOrigin, ValidationCallbackToken: config.Secret(s.tokens[id+"-callback"])}
	}
	cfg := &config.Config{
		Server:   config.ServerConfig{PublicBind: "127.0.0.1:0", ServiceBind: "127.0.0.1:0", DataDir: t.TempDir(), PublicOrigin: e2eOperatorOrigin},
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(86400 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Browser:  config.BrowserConfig{Host: e2eOperatorHost, Issuer: e2eOperatorIssuer, TrustedProxyIPs: []string{"127.0.0.1"}, AllowedGroups: []string{"admins"}},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{scenarioPublicKey(s.agentKey)}}},
		PrincipalIssuers: []config.PrincipalIssuerConfig{
			{ID: "ilekun", Enabled: true, PublicKeys: []string{scenarioPublicKey(s.issuerKey)}, AgentIDPrefix: "ilekun.", RuntimeID: "ilekun"},
		},
		Services: []config.ServiceConfig{service("e2e", s.e2e.URL), service("ilekun", "https://ilekun.example.test")},
		RequestAttestation: &config.RequestAttestationConfig{
			FutureClockSkew:      duration.Duration(5 * time.Second),
			ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("replay-fingerprint-key-32-bytes!"))),
			Signers: []config.RequestSignerConfig{
				{ID: "host-signer", Enabled: true, PublicKeys: []string{scenarioPublicKey(s.arkKey)}, AllowedRuntimes: []string{"agent-runtime"}},
				{ID: "ilekun", Enabled: true, AllowRelay: true, PublicKeys: []string{scenarioPublicKey(s.signerKey), scenarioPublicKey(s.relayKey)}, AllowedRuntimes: []string{"ilekun"}},
			},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("scenario configuration rejected: %v", err)
	}
	persistent, err := store.Open(t.Context(), cfg.Server.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	api, err := httpapi.New(cfg, authority.New(cfg, persistent, channel.NewOperator()))
	if err != nil {
		t.Fatal(err)
	}
	s.public = httptest.NewTLSServer(api.PublicHandler())
	t.Cleanup(s.public.Close)
	s.service = httptest.NewTLSServer(api.ServiceHandler())
	t.Cleanup(s.service.Close)
	e2eService.config = e2eConfig{AuthorityURL: s.service.URL, ServiceToken: secret(s.tokens["e2e"]), Timeout: duration.Duration(5 * time.Second)}
	e2eService.http = s.client
	return s
}

func (s *ilekunScenario) do(request *http.Request) (int, []byte) {
	s.t.Helper()
	response, err := s.client.Do(request)
	if err != nil {
		s.t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		s.t.Fatal(err)
	}
	return response.StatusCode, body
}

// authorityTool calls one tool on the authority's public MCP endpoint.
func (s *ilekunScenario) authorityTool(name string, arguments any, headers map[string]string) (map[string]any, bool) {
	s.t.Helper()
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
	request, _ := http.NewRequest(http.MethodPost, s.public.URL+"/mcp", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	status, response := s.do(request)
	if status != http.StatusOK {
		s.t.Fatalf("authority MCP status %d: %s", status, response)
	}
	return decodeToolText(s.t, response)
}

func decodeToolText(t *testing.T, body []byte) (map[string]any, bool) {
	t.Helper()
	var envelope struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(body, &envelope); err != nil || len(envelope.Result.Content) != 1 {
		t.Fatalf("invalid MCP response: %s", body)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &payload); err != nil {
		t.Fatalf("invalid MCP text: %s", body)
	}
	return payload, envelope.Result.IsError
}

func (s *ilekunScenario) operatorRequest(method, path string, body any, csrf string) *http.Request {
	var reader io.Reader
	if body != nil {
		encoded, _ := json.Marshal(body)
		reader = bytes.NewReader(encoded)
	}
	request, _ := http.NewRequest(method, s.public.URL+path, reader)
	request.Host = e2eOperatorHost
	// The headers the auth gateway forwards for a verified human in admins.
	request.Header.Set("X-Auth-Kind", "human")
	request.Header.Set("X-Auth-Issuer", e2eOperatorIssuer)
	request.Header.Set("X-Auth-Subject", e2eOperatorSubject)
	request.Header.Set("X-Auth-Session", "e2e-session")
	request.Header.Set("X-Auth-Groups", "admins")
	if csrf != "" {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", e2eOperatorOrigin)
		request.Header.Set("X-Nebartva-CSRF", csrf)
	}
	return request
}

type operatorSnapshot struct {
	CSRF     string `json:"csrf"`
	Snapshot struct {
		PendingRequests []map[string]any `json:"pending_requests"`
		ActiveGrants    []map[string]any `json:"active_grants"`
		Agents          []map[string]any `json:"agents"`
		Issuers         []map[string]any `json:"principal_issuers"`
	} `json:"snapshot"`
}

func (s *ilekunScenario) snapshot() operatorSnapshot {
	s.t.Helper()
	status, body := s.do(s.operatorRequest(http.MethodGet, "/operator/api/snapshot", nil, ""))
	var snapshot operatorSnapshot
	if status != http.StatusOK || json.Unmarshal(body, &snapshot) != nil {
		s.t.Fatalf("snapshot status %d: %s", status, body)
	}
	return snapshot
}

// requestAndDecide asks for an e2e.echo grant with an operator-channel
// approval proof, then decides it through the operator API.
func (s *ilekunScenario) requestAndDecide(proof, agentID, message string, approve bool) {
	s.t.Helper()
	result, isError := s.authorityTool("request_grant", map[string]any{"purpose": "Ilekun E2E", "service": "e2e", "type": capabilityType, "payload": map[string]string{"message": message}, "scope": "agent", "standing": true}, map[string]string{requestattestation.ApprovalProofHeader: proof})
	if isError || result["state"] != "pending" || result["notification_state"] != "delivered" {
		s.t.Fatalf("request_grant=%#v", result)
	}
	snapshot := s.snapshot()
	var pending map[string]any
	for _, item := range snapshot.Snapshot.PendingRequests {
		if item["id"] == result["request_id"] {
			pending = item
		}
	}
	if pending == nil || pending["agent_id"] != agentID || pending["notification_state"] != "delivered" {
		s.t.Fatalf("pending request missing from the operator snapshot: %#v", snapshot.Snapshot.PendingRequests)
	}
	status, body := s.do(s.operatorRequest(http.MethodPost, "/operator/api/decisions", map[string]any{"request_id": result["request_id"], "decision_nonce": pending["decision_nonce"], "option_index": 0, "approve": approve}, snapshot.CSRF))
	if status != http.StatusOK {
		s.t.Fatalf("operator decision status %d: %s", status, body)
	}
}

// echo calls e2e_echo on the E2E service with the given Nebartva-Request.
func (s *ilekunScenario) echo(attestation, pathQuery string, body []byte, idempotencyKey string) (map[string]any, bool) {
	s.t.Helper()
	return s.echoAs(attestation, pathQuery, "application/json", body, idempotencyKey)
}

func (s *ilekunScenario) echoAs(attestation, pathQuery, contentType string, body []byte, idempotencyKey string) (map[string]any, bool) {
	s.t.Helper()
	request, _ := http.NewRequest(http.MethodPost, s.e2e.URL+pathQuery, bytes.NewReader(body))
	request.Header.Set("Content-Type", contentType)
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	request.Header.Set(nebartvamint.RequestHeader, attestation)
	status, response := s.do(request)
	if status != http.StatusOK {
		s.t.Fatalf("E2E status %d: %s", status, response)
	}
	return decodeToolText(s.t, response)
}

func echoBody(message string) []byte {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": map[string]any{"name": "e2e_echo", "arguments": map[string]string{"message": message}}})
	return body
}

func (s *ilekunScenario) mint(token string, err error) string {
	s.t.Helper()
	if err != nil {
		s.t.Fatal(err)
	}
	return token
}

func TestIlekunTokenPrincipalWithOperatorApproval(t *testing.T) {
	s := newIlekunScenario(t)
	now := time.Now().Unix()
	const agentID = "ilekun.dev-laptop"
	const sessionID = "tok-01jabcdef"
	proof := s.mint(nebartvamint.ApprovalSession(s.issuerKey, nebartvamint.ApprovalSessionClaims{AgentID: agentID, SessionID: sessionID, RuntimeID: "ilekun", IssuedAt: now, ExpiresAt: now + 300, ApprovalChannel: &nebartvamint.OperatorChannel}))
	s.requestAndDecide(proof, agentID, "hello ilekun", true)

	snapshot := s.snapshot()
	if len(snapshot.Snapshot.Issuers) != 1 || snapshot.Snapshot.Issuers[0]["id"] != "ilekun" || snapshot.Snapshot.Issuers[0]["agent_id_prefix"] != "ilekun." || snapshot.Snapshot.Issuers[0]["active_key_count"] != float64(1) {
		t.Fatalf("principal issuers=%#v", snapshot.Snapshot.Issuers)
	}
	if len(snapshot.Snapshot.ActiveGrants) != 1 || snapshot.Snapshot.ActiveGrants[0]["agent_id"] != agentID {
		t.Fatalf("active grants=%#v", snapshot.Snapshot.ActiveGrants)
	}
	for _, agent := range snapshot.Snapshot.Agents {
		if agent["id"] == agentID {
			t.Fatal("issuer principal listed as an agent registration")
		}
	}

	// grant_status with an issuer-signed legacy Agent-Session token.
	legacy := s.mint(nebartvamint.AgentSession(s.issuerKey, nebartvamint.AgentSessionClaims{AgentID: agentID, SessionID: sessionID, IssuedAt: now}))
	status, isError := s.authorityTool("grant_status", map[string]any{}, map[string]string{nebartvamint.AgentSessionHeader: legacy})
	if grants, _ := status["grants"].([]any); isError || len(grants) != 1 {
		t.Fatalf("grant_status=%#v", status)
	}

	// Ilekun signs an attestation for the token principal to call e2e.
	body := echoBody("hello ilekun")
	assertion := s.mint(nebartvamint.LocalSession(s.issuerKey, nebartvamint.LocalSessionClaims{AgentID: agentID, SessionID: sessionID, RuntimeID: "ilekun", IssuedAt: now, ExpiresAt: now + 300}))
	attestation := s.mint(nebartvamint.RequestAttestation(s.signerKey, nebartvamint.RequestAttestationClaims{SignerID: "ilekun", Assertion: assertion, ServiceID: "e2e", Request: nebartvamint.NewBinding("POST", "/mcp", "application/json", "idem-ilekun-1", body), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	result, isError := s.echo(attestation, "/mcp", body, "idem-ilekun-1")
	if isError || result["value"] != "hello ilekun" || result["agent_id"] != agentID {
		t.Fatalf("token principal echo=%#v", result)
	}

	// A wrong runtime in the issuer assertion is denied.
	wrongRuntime := s.mint(nebartvamint.LocalSession(s.issuerKey, nebartvamint.LocalSessionClaims{AgentID: agentID, SessionID: sessionID, RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300}))
	denied := s.mint(nebartvamint.RequestAttestation(s.signerKey, nebartvamint.RequestAttestationClaims{SignerID: "ilekun", Assertion: wrongRuntime, ServiceID: "e2e", Request: nebartvamint.NewBinding("POST", "/mcp", "application/json", "", body), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	if result, isError := s.echo(denied, "/mcp", body, ""); !isError || result["error"] != "request_attestation_invalid" {
		t.Fatalf("wrong runtime echo=%#v", result)
	}

	// A denied operator decision grants nothing.
	other := s.mint(nebartvamint.ApprovalSession(s.issuerKey, nebartvamint.ApprovalSessionClaims{AgentID: "ilekun.workstation", SessionID: "tok-workstation", RuntimeID: "ilekun", IssuedAt: now, ExpiresAt: now + 300, ApprovalChannel: &nebartvamint.OperatorChannel}))
	s.requestAndDecide(other, "ilekun.workstation", "hello workstation", false)
	deniedAssertion := s.mint(nebartvamint.LocalSession(s.issuerKey, nebartvamint.LocalSessionClaims{AgentID: "ilekun.workstation", SessionID: "tok-workstation", RuntimeID: "ilekun", IssuedAt: now, ExpiresAt: now + 300}))
	deniedBody := echoBody("hello workstation")
	deniedRequest := s.mint(nebartvamint.RequestAttestation(s.signerKey, nebartvamint.RequestAttestationClaims{SignerID: "ilekun", Assertion: deniedAssertion, ServiceID: "e2e", Request: nebartvamint.NewBinding("POST", "/mcp", "application/json", "", deniedBody), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	if result, isError := s.echo(deniedRequest, "/mcp", deniedBody, ""); !isError || result["error"] != "no_matching_grant" {
		t.Fatalf("denied principal echo=%#v", result)
	}
}

func TestIlekunRelaysAgentRequest(t *testing.T) {
	s := newIlekunScenario(t)
	now := time.Now().Unix()
	proof := s.mint(nebartvamint.ApprovalSession(s.agentKey, nebartvamint.ApprovalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300, ApprovalChannel: &nebartvamint.OperatorChannel}))
	s.requestAndDecide(proof, "agent-a", "hello relay", true)

	// The agent signs its request to Ilekun; Ilekun authenticates it as the
	// ilekun service, which consumes the inbound jti.
	// Long but valid binding fields push the relayed header above 16 KiB.
	padding := "?pad=" + strings.Repeat("p", 4000)
	contentType := "application/json; pad=" + strings.Repeat("c", 480)
	inboundKey := "idem-inbound-" + strings.Repeat("i", 240)
	relayKey := "idem-relay-" + strings.Repeat("r", 240)
	inboundBody := []byte(`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"e2e__e2e_echo","arguments":{"message":"hello relay"}}}`)
	inboundBinding := nebartvamint.NewBinding("POST", "/mcp"+padding, contentType, inboundKey, inboundBody)
	local := s.mint(nebartvamint.LocalSession(s.agentKey, nebartvamint.LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300}))
	inbound := s.mint(nebartvamint.RequestAttestation(s.arkKey, nebartvamint.RequestAttestationClaims{SignerID: "host-signer", Assertion: local, ServiceID: "ilekun", Request: inboundBinding, JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	// Relaying before Ilekun consumed the inbound attestation is refused.
	rewritten := echoBody("hello relay")
	early := s.mint(nebartvamint.RelayedAttestation(s.relayKey, nebartvamint.RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "e2e", Inbound: inbound, Request: nebartvamint.NewBinding("POST", "/mcp"+padding, contentType, relayKey, rewritten), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	if result, isError := s.echoAs(early, "/mcp"+padding, contentType, rewritten, relayKey); !isError || result["error"] != "relay_inbound_unconsumed" {
		t.Fatalf("relay before inbound consumption=%#v", result)
	}
	authentication, _ := json.Marshal(map[string]any{"version": requestattestation.AuthenticationVersion, "request_attestation": inbound, "observed_request": inboundBinding})
	request, _ := http.NewRequest(http.MethodPost, s.service.URL+"/v1/request-authenticate", bytes.NewReader(authentication))
	request.Header.Set("Authorization", "Bearer "+s.tokens["ilekun"])
	status, body := s.do(request)
	var authenticated requestattestation.AuthenticationResponse
	if status != http.StatusOK || json.Unmarshal(body, &authenticated) != nil || !authenticated.Authenticated || authenticated.AgentID != "agent-a" {
		t.Fatalf("inbound authentication status %d: %s", status, body)
	}

	// Ilekun rewrites the request and relays it to e2e.
	relayed := s.mint(nebartvamint.RelayedAttestation(s.relayKey, nebartvamint.RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "e2e", Inbound: inbound, Request: nebartvamint.NewBinding("POST", "/mcp"+padding, contentType, relayKey, rewritten), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	if len(relayed) <= requestattestation.MaximumCompactBytes {
		t.Fatalf("relayed header is only %d bytes", len(relayed))
	}
	result, isError := s.echoAs(relayed, "/mcp"+padding, contentType, rewritten, relayKey)
	if isError || result["value"] != "hello relay" || result["retry"] != false || result["agent_id"] != "agent-a" {
		t.Fatalf("relayed echo=%#v", result)
	}
	retry, isError := s.echoAs(relayed, "/mcp"+padding, contentType, rewritten, relayKey)
	if isError || retry["retry"] != true {
		t.Fatalf("relayed exact retry=%#v", retry)
	}
	changed, isError := s.echoAs(relayed, "/mcp"+padding, contentType, echoBody("hello other"), relayKey)
	if !isError || changed["error"] != "request_binding_mismatch" {
		t.Fatalf("relayed changed body=%#v", changed)
	}
	// The agent's original attestation is not valid at e2e.
	original, isError := s.echoAs(inbound, "/mcp"+padding, contentType, rewritten, relayKey)
	if !isError || original["error"] != "request_attestation_invalid" {
		t.Fatalf("inbound attestation used upstream=%#v", original)
	}
}

// authenticateInbound is Ilekun's own check of an agent's request: it
// authenticates the inbound attestation as the ilekun service, which
// consumes its jti.
func (s *ilekunScenario) authenticateInbound(inbound string, binding nebartvamint.RequestBinding) {
	s.t.Helper()
	authentication, _ := json.Marshal(map[string]any{"version": requestattestation.AuthenticationVersion, "request_attestation": inbound, "observed_request": binding})
	request, _ := http.NewRequest(http.MethodPost, s.service.URL+"/v1/request-authenticate", bytes.NewReader(authentication))
	request.Header.Set("Authorization", "Bearer "+s.tokens["ilekun"])
	status, body := s.do(request)
	var authenticated requestattestation.AuthenticationResponse
	if status != http.StatusOK || json.Unmarshal(body, &authenticated) != nil || !authenticated.Authenticated {
		s.t.Fatalf("inbound authentication status %d: %s", status, body)
	}
}

// relayAuthorityTool is an agent's call of the Ilekun-prefixed authority
// tool, relayed by Ilekun to the authority's public MCP endpoint. The agent
// sends Ilekun nothing beyond its request attestation; its approval channel
// travels in the nested local session.
func (s *ilekunScenario) relayAuthorityTool(name string, arguments any, approvalChannel *nebartvamint.Channel) (map[string]any, bool) {
	s.t.Helper()
	now := time.Now().Unix()
	inboundBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "nebartva__" + name, "arguments": arguments}})
	inboundBinding := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", inboundBody)
	local := s.mint(nebartvamint.LocalSession(s.agentKey, nebartvamint.LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now, ExpiresAt: now + 300, ApprovalChannel: approvalChannel}))
	inbound := s.mint(nebartvamint.RequestAttestation(s.arkKey, nebartvamint.RequestAttestationClaims{SignerID: "host-signer", Assertion: local, ServiceID: "ilekun", Request: inboundBinding, JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	s.authenticateInbound(inbound, inboundBinding)

	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": name, "arguments": arguments}})
	relayed := s.mint(nebartvamint.RelayedAttestation(s.relayKey, nebartvamint.RelayedAttestationClaims{RelayID: "ilekun", ServiceID: nebartvamint.AuthorityServiceID, Inbound: inbound, Request: nebartvamint.NewBinding("POST", "/mcp", "application/json", "", body), JTI: s.mint(nebartvamint.NewJTI()), IssuedAt: now, ExpiresAt: now + 30}))
	request, _ := http.NewRequest(http.MethodPost, s.public.URL+"/mcp", bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(nebartvamint.RequestHeader, relayed)
	status, response := s.do(request)
	if status != http.StatusOK {
		s.t.Fatalf("authority MCP status %d: %s", status, response)
	}
	return decodeToolText(s.t, response)
}

func TestIlekunRelaysAuthorityTools(t *testing.T) {
	s := newIlekunScenario(t)
	services, isError := s.relayAuthorityTool("list_services", map[string]any{}, nil)
	if isError || !strings.Contains(fmt.Sprint(services["services"]), "e2e") {
		t.Fatalf("relayed list_services=%#v", services)
	}

	// A headless session cannot request a grant.
	arguments := map[string]any{"purpose": "Relayed grant", "service": "e2e", "type": capabilityType, "payload": map[string]string{"message": "hello authority"}, "scope": "agent", "standing": true}
	if result, isError := s.relayAuthorityTool("request_grant", arguments, nil); !isError || result["error"] != "approval_channel_required" {
		t.Fatalf("headless relayed request_grant=%#v", result)
	}
	result, isError := s.relayAuthorityTool("request_grant", arguments, &nebartvamint.OperatorChannel)
	if isError || result["state"] != "pending" || result["notification_state"] != "delivered" {
		t.Fatalf("relayed request_grant=%#v", result)
	}
	snapshot := s.snapshot()
	var pending map[string]any
	for _, item := range snapshot.Snapshot.PendingRequests {
		if item["id"] == result["request_id"] {
			pending = item
		}
	}
	if pending == nil || pending["agent_id"] != "agent-a" {
		t.Fatalf("relayed request missing from the operator snapshot: %#v", snapshot.Snapshot.PendingRequests)
	}
	status, body := s.do(s.operatorRequest(http.MethodPost, "/operator/api/decisions", map[string]any{"request_id": result["request_id"], "decision_nonce": pending["decision_nonce"], "option_index": 0, "approve": true}, snapshot.CSRF))
	if status != http.StatusOK {
		t.Fatalf("operator decision status %d: %s", status, body)
	}

	grants, isError := s.relayAuthorityTool("grant_status", map[string]any{}, nil)
	list, _ := grants["grants"].([]any)
	if isError || len(list) != 1 {
		t.Fatalf("relayed grant_status=%#v", grants)
	}
	grantID, _ := list[0].(map[string]any)["id"].(string)
	if grantID == "" {
		t.Fatalf("grant without id: %#v", list[0])
	}
	released, isError := s.relayAuthorityTool("release_grant", map[string]any{"grant_id": grantID}, nil)
	if isError || released["pending"] != true {
		t.Fatalf("relayed release_grant=%#v", released)
	}
}
