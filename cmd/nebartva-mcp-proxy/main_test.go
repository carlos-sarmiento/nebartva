package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func TestProxyRereadsIdentityForEveryRequest(t *testing.T) {
	var identities []string
	var approvalProofs []string
	var localAssertions []string
	var unsignedChannels []string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		identities = append(identities, request.Header.Get("Agent-Session"))
		approvalProofs = append(approvalProofs, request.Header.Get(requestattestation.ApprovalProofHeader))
		localAssertions = append(localAssertions, request.Header.Get("Agent-Session-Assertion"))
		unsignedChannels = append(unsignedChannels, request.Header.Get("Agent-Approval-Channel"))
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer server.Close()
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "session-token")
	if err := os.WriteFile(tokenPath, []byte("token-one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := &proxy{config: proxyConfig{UpstreamURL: server.URL, UpstreamKind: "authority", IdentityMode: "legacy-v1", TimeoutSeconds: 5, MaximumResponseBytes: 64 * 1024}, tokenFile: tokenPath, approval: "signed-approval-proof", http: &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
	message := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !json.Valid(proxy.forward(t.Context(), message)) {
		t.Fatal("invalid first response")
	}
	if err := os.WriteFile(tokenPath, []byte("token-two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !json.Valid(proxy.forward(t.Context(), message)) {
		t.Fatal("invalid second response")
	}
	if len(identities) != 2 || identities[0] != "token-one" || identities[1] != "token-two" {
		t.Fatal("proxy did not reread the replacement identity token")
	}
	if len(approvalProofs) != 2 || approvalProofs[0] != "signed-approval-proof" || approvalProofs[1] != "signed-approval-proof" {
		t.Fatal("proxy did not forward the signed authority approval proof")
	}
	if localAssertions[0] != "" || localAssertions[1] != "" {
		t.Fatal("proxy forwarded a signer-only assertion to the authority")
	}
	if unsignedChannels[0] != "" || unsignedChannels[1] != "" {
		t.Fatal("proxy forwarded an unsigned approval channel")
	}
}

func TestProxyKeepsLocalAssertionInsideRequestSignerBoundary(t *testing.T) {
	var localAssertion string
	var approvalProof string
	var requestAttestation string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		localAssertion = request.Header.Get("Agent-Session-Assertion")
		approvalProof = request.Header.Get(requestattestation.ApprovalProofHeader)
		requestAttestation = request.Header.Get(nebartvaclient.HeaderName)
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer server.Close()
	attester := &recordingAttester{result: nebartvaclient.Result{Attestation: "signed-request-attestation"}}
	proxy := &proxy{
		config: proxyConfig{
			UpstreamURL:          server.URL,
			UpstreamKind:         "resource",
			IdentityMode:         "request-attestation",
			ServiceID:            "resource-service",
			TimeoutSeconds:       5,
			MaximumResponseBytes: 64 * 1024,
		},
		approval:    "signed-approval-proof",
		http:        &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		attestation: attester,
	}
	message := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if !json.Valid(proxy.forward(t.Context(), message)) {
		t.Fatal("invalid response")
	}
	if localAssertion != "" {
		t.Fatal("proxy forwarded the local session assertion to a resource service")
	}
	if approvalProof != "" {
		t.Fatal("proxy forwarded the authority approval proof to a resource service")
	}
	if requestAttestation != "signed-request-attestation" {
		t.Fatal("proxy did not forward the request attestation")
	}
	if attester.localAssertion != "" || attester.approvalProof != "" {
		t.Fatal("proxy exposed an assertion through resource request headers before signing")
	}
}

func TestProxyRejectsIdentityFileWithGroupAccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Set the mode explicitly: WriteFile's mode passes through the umask,
	// and a 077 umask would leave the file safe and the test meaningless.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readToken(path); err == nil {
		t.Fatal("unsafe identity file accepted")
	}
}

func TestProxyRejectsKnownOversizedResponseBeforeReading(t *testing.T) {
	tokenPath := filepath.Join(t.TempDir(), "session-token")
	if err := os.WriteFile(tokenPath, []byte("token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := &trackingBody{}
	client := &http.Client{Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			ContentLength: 268435457,
			Body:          body,
			Header:        make(http.Header),
		}, nil
	})}
	proxy := &proxy{
		config: proxyConfig{
			UpstreamURL:          "https://nebartva.example.test/mcp",
			IdentityMode:         "legacy-v1",
			TimeoutSeconds:       60,
			MaximumResponseBytes: 268435456,
		},
		tokenFile: tokenPath,
		http:      client,
	}
	response := proxy.forward(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if body.read {
		t.Fatal("oversized response body was read")
	}
	if !bytes.Contains(response, []byte("upstream_response_invalid")) {
		t.Fatalf("response=%s", response)
	}
}

func TestProxyConfigurationUsesInvocationArguments(t *testing.T) {
	cfg, err := loadConfigFromArguments([]string{
		"https://nebartva.example.test/mcp",
		"--upstream-kind", "authority",
		"--identity-mode", "legacy-v1",
		"--ordinary-auth-token-file", "/run/secrets/nebartva-service-token",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UpstreamURL != "https://nebartva.example.test/mcp" || cfg.UpstreamKind != "authority" || cfg.OrdinaryAuthTokenFile != "/run/secrets/nebartva-service-token" || cfg.TimeoutSeconds != 60 || cfg.MaximumResponseBytes != 268435456 {
		t.Fatalf("config=%#v", cfg)
	}
}

func TestProxyConfigurationRequiresValidUpstream(t *testing.T) {
	for _, value := range []string{"", "/relative", "file:///tmp/socket", "https://user@example.test/mcp"} {
		t.Run(value, func(t *testing.T) {
			if _, err := loadConfigFromArguments([]string{value, "--upstream-kind", "authority", "--identity-mode", "legacy-v1"}); err == nil {
				t.Fatalf("unsafe upstream accepted: %q", value)
			}
		})
	}
}

func TestProxyConfigurationRejectsUnknownAndPositionalArguments(t *testing.T) {
	for _, arguments := range [][]string{
		{"--unknown", "value"},
		{"https://nebartva.example.test/mcp", "--upstream-kind", "authority", "--identity-mode", "legacy-v1", "--unknown", "value"},
		{"https://nebartva.example.test/mcp", "--upstream-kind", "authority", "--identity-mode", "legacy-v1", "unexpected"},
	} {
		if _, err := loadConfigFromArguments(arguments); err == nil {
			t.Fatalf("unsafe arguments accepted: %#v", arguments)
		}
	}
}

func TestProxyConfigurationRejectsOutOfRangeBounds(t *testing.T) {
	for _, arguments := range [][]string{
		{"https://nebartva.example.test/mcp", "--upstream-kind", "authority", "--identity-mode", "legacy-v1", "--timeout-seconds", "121"},
		{"https://nebartva.example.test/mcp", "--upstream-kind", "authority", "--identity-mode", "legacy-v1", "--maximum-response-bytes", "268435457"},
	} {
		if _, err := loadConfigFromArguments(arguments); err == nil {
			t.Fatalf("out-of-range arguments accepted: %#v", arguments)
		}
	}
}

func TestProxyConfigurationRequiresUpstreamKind(t *testing.T) {
	for _, kind := range []string{"", "unknown"} {
		arguments := []string{"https://nebartva.example.test/mcp", "--upstream-kind", kind, "--identity-mode", "request-attestation", "--service-id", "resource"}
		if _, err := loadConfigFromArguments(arguments); err == nil {
			t.Fatalf("upstream kind accepted: %q", kind)
		}
	}
}

func TestProxyConfigurationRejectsAuthorityRequestAttestation(t *testing.T) {
	arguments := []string{"https://nebartva.example.test/mcp", "--upstream-kind", "authority", "--identity-mode", "request-attestation", "--service-id", "nebartva"}
	if _, err := loadConfigFromArguments(arguments); err == nil {
		t.Fatal("authority accepted request-attestation mode")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

type recordingAttester struct {
	result         nebartvaclient.Result
	localAssertion string
	approvalProof  string
}

func (a *recordingAttester) Attest(_ context.Context, _, _, _ string, headers http.Header, _ []byte, _ string) (nebartvaclient.Result, error) {
	a.localAssertion = headers.Get("Agent-Session-Assertion")
	a.approvalProof = headers.Get(requestattestation.ApprovalProofHeader)
	return a.result, nil
}

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type trackingBody struct {
	read bool
}

func (body *trackingBody) Read(_ []byte) (int, error) {
	body.read = true
	return 0, io.EOF
}

func (*trackingBody) Close() error {
	return nil
}

func TestProxyStreamableHTTPNegotiation(t *testing.T) {
	for _, contentType := range []string{"application/json", "text/event-stream"} {
		t.Run(contentType, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Accept") != "application/json, text/event-stream" {
					w.WriteHeader(406)
					return
				}
				var message map[string]any
				_ = json.NewDecoder(r.Body).Decode(&message)
				if message["id"] == nil {
					w.WriteHeader(202)
					return
				}
				w.Header().Set("Content-Type", contentType)
				if contentType == "text/event-stream" {
					_, _ = io.WriteString(w, "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\"}}\r\n\r\n")
				} else {
					_, _ = io.WriteString(w, "{\n\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\"}}")
				}
			}))
			defer server.Close()
			p := &proxy{config: proxyConfig{UpstreamURL: server.URL, IdentityMode: "request-attestation", MaximumResponseBytes: 65536}, http: server.Client(), attestation: &recordingAttester{result: nebartvaclient.Result{Attestation: "attestation"}}}
			response := p.forward(t.Context(), []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
			if !json.Valid(response) || !bytes.Contains(response, []byte(`"protocolVersion"`)) || bytes.Contains(response, []byte("\n")) {
				t.Fatalf("invalid initialization: %s", response)
			}
			if response = p.forward(t.Context(), []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)); len(response) != 0 {
				t.Fatalf("notification produced response: %s", response)
			}
		})
	}
}

func TestProxyFailureIsProtocolError(t *testing.T) {
	var response map[string]any
	if err := json.Unmarshal(rpcFailure(json.RawMessage("1"), "upstream_rejected"), &response); err != nil {
		t.Fatal(err)
	}
	if response["error"] == nil || response["result"] != nil {
		t.Fatal("transport failure disguised as successful tool result")
	}
}

func TestProxyServiceIDCompatibility(t *testing.T) {
	base := []string{"https://resource.example.test/mcp", "--upstream-kind", "resource", "--identity-mode", "request-attestation"}
	for _, flag := range []string{"--service-id", "--service-alias"} {
		cfg, err := loadConfigFromArguments(append(append([]string{}, base...), flag, "resource"))
		if err != nil || cfg.ServiceID != "resource" {
			t.Fatalf("flag=%s error=%v", flag, err)
		}
	}
	_, err := loadConfigFromArguments(append(base, "--service-id", "resource", "--service-alias", "other"))
	if err == nil {
		t.Fatal("ambiguous destination accepted")
	}
}
