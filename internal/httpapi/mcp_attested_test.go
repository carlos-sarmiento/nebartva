package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// recordingAdapter is an Ikat stand-in that records published requests.
type recordingAdapter struct{ published []domain.Request }

func (r *recordingAdapter) Name() string { return "ikat" }
func (r *recordingAdapter) Publish(_ context.Context, request domain.Request, _ string) (string, error) {
	r.published = append(r.published, request)
	return "message-1", nil
}
func (r *recordingAdapter) Settle(context.Context, domain.Request, string, string) error { return nil }
func (r *recordingAdapter) PublishRelease(context.Context, domain.GrantReleaseRequest, string) (string, error) {
	return "release-1", nil
}
func (r *recordingAdapter) SettleRelease(context.Context, domain.GrantReleaseRequest, string, string) error {
	return nil
}
func (r *recordingAdapter) ParseInteraction([]byte) (channel.Interaction, error) {
	return channel.Interaction{}, nil
}

// attestedMCP is an authority whose MCP endpoint takes requests relayed by
// Ilekun for the agent agent-a, or signed directly by its signer.
type attestedMCP struct {
	t          *testing.T
	server     *Server
	authority  *authority.Authority
	persistent *store.Store
	ilekun     domain.Service
	adapter    *recordingAdapter
	agentKey   ed25519.PrivateKey
	arkKey     ed25519.PrivateKey
	relayKey   ed25519.PrivateKey
	jtis       int
}

func testKey(name string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("httpapi attested mcp " + name))
	return ed25519.NewKeyFromSeed(seed[:])
}

func encodedPublic(key ed25519.PrivateKey) string {
	return base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
}

func newAttestedMCP(t *testing.T) *attestedMCP {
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

	m := &attestedMCP{t: t, adapter: &recordingAdapter{}, agentKey: testKey("agent"), arkKey: testKey("ark"), relayKey: testKey("relay")}
	service := func(id string) config.ServiceConfig {
		return config.ServiceConfig{ID: id, DisplayName: id, Enabled: true, ServiceTokens: []config.Secret{config.Secret(id + "-service-token-at-least-32-bytes")}, CallbackOrigin: validation.URL, ValidationCallbackToken: config.Secret(id + "-callback-token-at-least-32-bytes")}
	}
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Requests: config.RequestConfig{Lifetime: duration.Duration(86400 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:    config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 100},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{encodedPublic(m.agentKey)}}},
		Services: []config.ServiceConfig{service("ilekun"), service("inventory")},
		RequestAttestation: &config.RequestAttestationConfig{
			FutureClockSkew:      duration.Duration(5 * time.Second),
			ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("replay-fingerprint-key-32-bytes!"))),
			Signers:              []config.RequestSignerConfig{{ID: "host-signer", Enabled: true, PublicKeys: []string{encodedPublic(m.arkKey)}, AllowedRuntimes: []string{"agent-runtime"}}, {ID: "ilekun", Enabled: true, AllowRelay: true, PublicKeys: []string{encodedPublic(m.relayKey)}, AllowedRuntimes: []string{"ilekun"}}},
		},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	m.persistent = persistent
	m.authority = authority.New(cfg, persistent, m.adapter, channel.NewOperator())
	// Revoking calls push notifications in the background through
	// http.DefaultTransport. Cleanups run last-registered first, so this waits
	// for those pushes before the transport and store are torn down.
	t.Cleanup(m.authority.WaitRevocationNotifications)
	m.server = &Server{config: cfg, authority: m.authority}
	m.ilekun, err = m.authority.AuthenticateService(t.Context(), "ilekun-service-token-at-least-32-bytes")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *attestedMCP) jti() string {
	m.jtis++
	return strings.Repeat("j", 21) + string(rune('a'+m.jtis/26)) + string(rune('a'+m.jtis%26))
}

func (m *attestedMCP) local(approvalChannel *nebartvamint.Channel) string {
	m.t.Helper()
	now := time.Now().Unix()
	token, err := nebartvamint.LocalSession(m.agentKey, nebartvamint.LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: now - 1, ExpiresAt: now + 300, ApprovalChannel: approvalChannel})
	if err != nil {
		m.t.Fatal(err)
	}
	return token
}

func (m *attestedMCP) attest(serviceID, assertion string, binding nebartvamint.RequestBinding) string {
	m.t.Helper()
	now := time.Now().Unix()
	token, err := nebartvamint.RequestAttestation(m.arkKey, nebartvamint.RequestAttestationClaims{SignerID: "host-signer", Assertion: assertion, ServiceID: serviceID, Request: binding, JTI: m.jti(), IssuedAt: now - 1, ExpiresAt: now + 30})
	if err != nil {
		m.t.Fatal(err)
	}
	return token
}

// relayed is what Ilekun sends the authority for an agent's call: the
// agent's inbound attestation, consumed by Ilekun's own check, nested in a
// relayed attestation binding the rewritten body.
func (m *attestedMCP) relayed(approvalChannel *nebartvamint.Channel, body string) string {
	m.t.Helper()
	original := nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(strings.Replace(body, `"name":"`, `"name":"nebartva__`, 1)))
	inbound := m.attest("ilekun", m.local(approvalChannel), original)
	authenticated, err := m.authority.AuthenticateAttested(m.t.Context(), m.ilekun, requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: inbound, Observed: requestattestation.RequestBinding{Method: original.Method, PathQuery: original.PathQuery, Headers: original.Headers, BodySHA256: original.BodySHA256}})
	if err != nil || !authenticated.Authenticated {
		m.t.Fatalf("Ilekun inbound authentication=%#v err=%v", authenticated, err)
	}
	now := time.Now().Unix()
	token, err := nebartvamint.RelayedAttestation(m.relayKey, nebartvamint.RelayedAttestationClaims{RelayID: "ilekun", ServiceID: requestattestation.AuthorityServiceID, Inbound: inbound, Request: nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(body)), JTI: m.jti(), IssuedAt: now, ExpiresAt: now + 30})
	if err != nil {
		m.t.Fatal(err)
	}
	return token
}

// call posts body to /mcp with headers and returns the tool result text and
// whether it is an error result.
func (m *attestedMCP) call(body string, headers map[string]string) (map[string]any, bool) {
	m.t.Helper()
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response := httptest.NewRecorder()
	m.server.mcp(response, request)
	var envelope struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || len(envelope.Result.Content) != 1 {
		m.t.Fatalf("response=%s err=%v", response.Body.String(), err)
	}
	var text map[string]any
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &text); err != nil {
		m.t.Fatal(err)
	}
	return text, envelope.Result.IsError
}

const grantCall = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"request_grant","arguments":{"purpose":"read mail","service":"inventory","type":"inventory.read","payload":{"tool":"search"},"scope":"session","ttl_seconds":600}}}`

func TestMCPRelayedRequestGrantUsesAssertionChannel(t *testing.T) {
	m := newAttestedMCP(t)
	// Legacy headers are ignored: an operator-channel approval proof would
	// route elsewhere if it were read.
	proof, err := nebartvamint.ApprovalSession(m.agentKey, nebartvamint.ApprovalSessionClaims{AgentID: "agent-a", SessionID: "other-session", RuntimeID: "agent-runtime", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 300, ApprovalChannel: &nebartvamint.OperatorChannel})
	if err != nil {
		t.Fatal(err)
	}
	result, isError := m.call(grantCall, map[string]string{
		requestattestation.RequestHeader:       m.relayed(&nebartvamint.Channel{Adapter: "ikat", Target: "room-1"}, grantCall),
		requestattestation.ApprovalProofHeader: proof,
		"Agent-Session":                        "ignored",
	})
	if isError || result["state"] != "pending" || result["request_id"] == "" {
		t.Fatalf("relayed request_grant=%#v", result)
	}
	if len(m.adapter.published) != 1 {
		t.Fatalf("published=%d", len(m.adapter.published))
	}
	published := m.adapter.published[0]
	if published.Channel != (domain.Channel{Adapter: "ikat", Target: "room-1"}) || published.AgentID != "agent-a" || published.ServiceID != "inventory" || published.Origin != "agent" {
		t.Fatalf("published request=%#v", published)
	}
}

func TestMCPAttestedRequestGrantDenials(t *testing.T) {
	m := newAttestedMCP(t)
	operatorProof, err := nebartvamint.ApprovalSession(m.agentKey, nebartvamint.ApprovalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 300, ApprovalChannel: &nebartvamint.OperatorChannel})
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(grantCall, "read mail", "read all mail", 1)
	for name, test := range map[string]struct {
		body    string
		headers map[string]string
		reason  string
	}{
		// A headless session gets no channel, even with a valid approval
		// proof alongside.
		"headless session": {grantCall, map[string]string{requestattestation.RequestHeader: m.relayed(nil, grantCall), requestattestation.ApprovalProofHeader: operatorProof}, "approval_channel_required"},
		"tampered body":    {tampered, map[string]string{requestattestation.RequestHeader: m.relayed(&nebartvamint.OperatorChannel, grantCall)}, "request_binding_mismatch"},
		"invalid header":   {grantCall, map[string]string{requestattestation.RequestHeader: "not.a.token", requestattestation.ApprovalProofHeader: operatorProof}, "request_attestation_invalid"},
		"empty header":     {grantCall, map[string]string{requestattestation.RequestHeader: "", requestattestation.ApprovalProofHeader: operatorProof}, "request_attestation_invalid"},
	} {
		t.Run(name, func(t *testing.T) {
			result, isError := m.call(test.body, test.headers)
			if !isError || result["error"] != test.reason {
				t.Fatalf("result=%#v, want %s", result, test.reason)
			}
		})
	}
	if len(m.adapter.published) != 0 {
		t.Fatalf("denied requests published: %#v", m.adapter.published)
	}
}

func TestMCPAttestedIdentityTools(t *testing.T) {
	m := newAttestedMCP(t)
	legacy, err := nebartvamint.AgentSession(m.agentKey, nebartvamint.AgentSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", IssuedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	list := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_services","arguments":{}}}`
	token := m.relayed(nil, list)
	if result, isError := m.call(list, map[string]string{requestattestation.RequestHeader: token}); isError || !strings.Contains(stringify(result), `"inventory"`) {
		t.Fatalf("relayed list_services=%#v", result)
	}
	// Every call needs a fresh attestation.
	if result, isError := m.call(list, map[string]string{requestattestation.RequestHeader: token, "Agent-Session": legacy}); !isError || result["error"] != "replay_detected" {
		t.Fatalf("replayed list_services=%#v", result)
	}

	status := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grant_status","arguments":{}}}`
	if result, isError := m.call(status, map[string]string{requestattestation.RequestHeader: m.relayed(nil, status)}); isError || !hasKey(result, "grants") {
		t.Fatalf("relayed grant_status=%#v", result)
	}
	// A direct attestation addressed to the authority works too.
	direct := m.attest(requestattestation.AuthorityServiceID, m.local(nil), nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(status)))
	if result, isError := m.call(status, map[string]string{requestattestation.RequestHeader: direct}); isError || !hasKey(result, "grants") {
		t.Fatalf("direct grant_status=%#v", result)
	}
	// An attestation addressed to Ilekun is not one for the authority.
	toIlekun := m.attest("ilekun", m.local(nil), nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(status)))
	if result, isError := m.call(status, map[string]string{requestattestation.RequestHeader: toIlekun, "Agent-Session": legacy}); !isError || result["error"] != "request_attestation_invalid" {
		t.Fatalf("Ilekun-audience grant_status=%#v", result)
	}

	release := `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"release_grant","arguments":{"grant_id":"unknown"}}}`
	if result, isError := m.call(release, map[string]string{requestattestation.RequestHeader: m.relayed(nil, release)}); !isError || result["error"] != "grant_not_found" {
		t.Fatalf("relayed release_grant=%#v", result)
	}
	if result, isError := m.call(release, map[string]string{requestattestation.RequestHeader: "garbage", "Agent-Session": legacy}); !isError || result["error"] != "request_attestation_invalid" {
		t.Fatalf("release_grant fell back to Agent-Session=%#v", result)
	}
}

// Without Nebartva-Request the token path is unchanged, and setup methods
// stay unauthenticated either way.
func TestMCPLegacyIdentityUnchanged(t *testing.T) {
	m := newAttestedMCP(t)
	legacy, err := nebartvamint.AgentSession(m.agentKey, nebartvamint.AgentSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", IssuedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	status := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grant_status","arguments":{}}}`
	if result, isError := m.call(status, map[string]string{"Agent-Session": legacy}); isError || !hasKey(result, "grants") {
		t.Fatalf("legacy grant_status=%#v", result)
	}
	if result, isError := m.call(status, nil); !isError || result["error"] != "agent_token_required" {
		t.Fatalf("anonymous grant_status=%#v", result)
	}
	proof, err := nebartvamint.ApprovalSession(m.agentKey, nebartvamint.ApprovalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session", RuntimeID: "agent-runtime", IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 300, ApprovalChannel: &nebartvamint.Channel{Adapter: "ikat", Target: "room-2"}})
	if err != nil {
		t.Fatal(err)
	}
	if result, isError := m.call(grantCall, map[string]string{requestattestation.ApprovalProofHeader: proof}); isError || result["state"] != "pending" {
		t.Fatalf("legacy request_grant=%#v", result)
	}
	if len(m.adapter.published) != 1 || m.adapter.published[0].Channel.Target != "room-2" {
		t.Fatalf("legacy request channel=%#v", m.adapter.published)
	}

	for _, body := range []string{`{"jsonrpc":"2.0","id":1,"method":"initialize"}`, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		request.Header.Set(requestattestation.RequestHeader, "garbage")
		response := httptest.NewRecorder()
		m.server.mcp(response, request)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"result"`) {
			t.Fatalf("%s with an attestation header: %d %s", body, response.Code, response.Body.String())
		}
	}
}

func hasKey(value map[string]any, key string) bool {
	_, ok := value[key]
	return ok
}

func stringify(value any) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}
