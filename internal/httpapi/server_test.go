package httpapi

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/serviceclient"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestGrantErrorMessagesGuideRetry(t *testing.T) {
	rejection := &serviceclient.RejectionError{Code: "ttl_out_of_range", MaxTTLSeconds: 300}
	message := grantErrorMessage(rejection, domain.ScopeSession)
	if !strings.Contains(message, "1 through 300") {
		t.Fatal(message)
	}
	// A scope rejection points at the scope the caller didn't ask for.
	scope := &serviceclient.RejectionError{Code: "scope_unsupported"}
	if m := grantErrorMessage(scope, domain.ScopeSession); !strings.Contains(m, "does not accept scope=session") || !strings.Contains(m, "Retry with scope=agent") || !strings.Contains(m, "standing=false with a finite ttl_seconds") || strings.Contains(m, "Retry with scope=session") {
		t.Fatal(m)
	}
	if m := grantErrorMessage(scope, domain.ScopeAgent); !strings.Contains(m, "does not accept scope=agent") || !strings.Contains(m, "Retry with scope=session, standing=false, and a finite ttl_seconds") {
		t.Fatal(m)
	}
	if m := grantErrorMessage(scope, ""); m == "" {
		t.Fatal("missing message for an unspecified scope")
	}
	response := httptest.NewRecorder()
	writeRPCGrantError(response, json.RawMessage(`1`), rejection, domain.ScopeSession)
	if !strings.Contains(response.Body.String(), `validation_rejected`) || !strings.Contains(response.Body.String(), `1 through 300`) {
		t.Fatal(response.Body.String())
	}
	response = httptest.NewRecorder()
	writeGrantError(response, http.StatusBadRequest, rejection, domain.ScopeSession)
	if !strings.Contains(response.Body.String(), `validation_rejected`) || !strings.Contains(response.Body.String(), `1 through 300`) {
		t.Fatal(response.Body.String())
	}
	for _, code := range []string{"service_not_registered", "service_unavailable", "validation_rejected", "request_invalid", "payload_invalid", "scope_invalid", "duration_invalid", "approval_channel_required", "authority_unavailable", "grant_not_found"} {
		if serviceErrorMessage(code) == "" {
			t.Fatalf("missing message for %s", code)
		}
	}
	if serviceErrorMessage("unrecognized_failure") == "" {
		t.Fatal("unknown codes need a safe fallback message")
	}
}

func TestMCPSkillExtension(t *testing.T) {
	server := &Server{}
	call := func(body string) map[string]any {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		response := httptest.NewRecorder()
		server.mcp(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
		var result map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	initialized := call(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	capabilities := initialized["result"].(map[string]any)["capabilities"].(map[string]any)
	if capabilities["resources"] == nil || capabilities["extensions"].(map[string]any)["io.modelcontextprotocol/skills"] == nil {
		t.Fatalf("missing skill capabilities: %#v", capabilities)
	}
	listed := call(`{"jsonrpc":"2.0","id":2,"method":"skills/list","params":{}}`)
	skill := listed["result"].(map[string]any)["skills"].([]any)[0].(map[string]any)
	resource := skill["resources"].([]any)[0].(map[string]any)
	digest := sha256.Sum256(nebartvaSkill)
	if resource["digest"] != fmt.Sprintf("sha256:%x", digest) || resource["size"] != float64(len(nebartvaSkill)) {
		t.Fatalf("invalid skill manifest: %#v", skill)
	}
	read := call(`{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"skill://nebartva/SKILL.md"}}`)
	text := read["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"]
	if text != string(nebartvaSkill) {
		t.Fatal("resources/read did not return the embedded skill")
	}
	// MCP clients and relays send request metadata; it is accepted and ignored.
	withMeta := call(`{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"skill://nebartva/SKILL.md","_meta":{"progressToken":"t"}}}`)
	if withMeta["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"] != string(nebartvaSkill) {
		t.Fatal("resources/read refused _meta")
	}
	for _, params := range []string{`{"uri":"skill://nebartva/SKILL.md","_meta":"x"}`, `{"uri":"skill://nebartva/SKILL.md","extra":1}`} {
		if refused := call(`{"jsonrpc":"2.0","id":5,"method":"resources/read","params":` + params + `}`); refused["error"] == nil {
			t.Fatalf("resources/read accepted %s", params)
		}
	}
}

func TestOperatorAssetsRequireExactTrustedBoundary(t *testing.T) {
	cfg := &config.Config{Browser: testBrowser()}
	server, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler := server.PublicHandler()
	request := httptest.NewRequest(http.MethodGet, "https://nebartva.example.test/operator/", nil)
	asOperator(request, "operator", "session-1")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `id="root"`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, "https://nebartva.example.test/operator/", nil)
	request.Host = "nebartva.example.test"
	request.RemoteAddr = "127.0.0.1:1234"
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("untrusted status=%d", response.Code)
	}
}

func TestMigrationModeSurfacesAreAbsent(t *testing.T) {
	cfg := &config.Config{Browser: testBrowser()}
	server, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://nebartva.example.test/operator/api/service-mode", strings.NewReader(`{"service_id":"canary","mode":"shadow"}`))
	asOperator(request, "operator", "session-1")
	response := httptest.NewRecorder()
	server.PublicHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("operator mode status=%d body=%s", response.Code, response.Body.String())
	}
	response = httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/v1/service-mode", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("service mode status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestMCPToolSchemaContainsNoIdentityOrChannelArguments(t *testing.T) {
	server := &Server{}
	request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	response := httptest.NewRecorder()
	server.mcp(response, request)
	body, _ := io.ReadAll(response.Result().Body)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, body)
	}
	text := string(body)
	if strings.Contains(text, "agent_token") || strings.Contains(text, "AGENT_SESSION_TOKEN") || strings.Contains(text, `\"channel\"`) {
		t.Fatalf("transport metadata leaked into tool schema: %s", text)
	}
	if !strings.Contains(text, `"name":"list_services"`) {
		t.Fatalf("service discovery tool missing: %s", text)
	}
}

func TestServiceRequestErrorStatuses(t *testing.T) {
	for code, want := range map[string]int{"service_not_registered": http.StatusNotFound, "service_unavailable": http.StatusServiceUnavailable, "authority_unavailable": http.StatusServiceUnavailable} {
		if got := requestErrorStatus(fmt.Errorf("%s", code)); got != want {
			t.Fatalf("%s: got %d, want %d", code, got, want)
		}
	}
	if !strings.Contains(serviceErrorMessage("service_not_registered"), "list_services") || !strings.Contains(serviceErrorMessage("service_unavailable"), "operator") {
		t.Fatal("service errors do not tell agents how to proceed")
	}
}

func TestMCPListServicesRequiresAgentIdentity(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Identity: config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second), SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")))},
		Agents:   []config.AgentConfig{{ID: "agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "passvault", DisplayName: "Secrets Broker", Enabled: true, CallbackOrigin: "https://example.test", ValidationCallbackToken: "callback-token"}},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	server := &Server{authority: authority.New(cfg, persistent)}
	call := func(token string) map[string]any {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_services","arguments":{}}}`))
		request.Header.Set("Agent-Session", token)
		response := httptest.NewRecorder()
		server.mcp(response, request)
		var result map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result["result"].(map[string]any)
	}
	if result := call(""); result["isError"] != true {
		t.Fatalf("anonymous call was accepted: %#v", result)
	}
	token, err := identity.Sign(private, identity.Claims{AgentID: "agent", SessionID: "session", IssuedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	result := call(token)
	if result["isError"] == true || !strings.Contains(fmt.Sprint(result), "passvault") {
		t.Fatalf("registered service missing: %#v", result)
	}
}

func TestGrantRequestInputRejectsCallerSuppliedChannel(t *testing.T) {
	var input domain.GrantRequestInput
	data := []byte(`{"channel":{"adapter":"ikat","target":"attacker-selected"},"purpose":"test","service":"canary","type":"canary.read","payload":{},"scope":"agent","standing":true}`)
	if err := strictRaw(data, &input); err == nil {
		t.Fatal("caller-supplied approval channel accepted")
	}
}

func TestEmbeddedReactAssetsAreServed(t *testing.T) {
	index, err := operatorUI.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	refs := regexp.MustCompile(`(?:src|href)="(/operator/assets/[^"]+)"`).FindAllStringSubmatch(string(index), -1)
	if len(refs) < 2 {
		t.Fatal("missing compiled scripts and styles")
	}
	cfg := &config.Config{Browser: testBrowser()}
	server, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		asset, err := fs.ReadFile(operatorUI, "ui/"+strings.TrimPrefix(ref[1], "/operator/"))
		if err != nil || len(asset) == 0 {
			t.Fatalf("missing asset %s: %v", ref[1], err)
		}
		req := httptest.NewRequest("GET", "https://nebartva.example.test"+ref[1], nil)
		asOperator(req, "operator", "session-1")
		response := httptest.NewRecorder()
		server.PublicHandler().ServeHTTP(response, req)
		if response.Code != 200 || response.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("asset not served securely: %s %d", ref[1], response.Code)
		}
	}
}
