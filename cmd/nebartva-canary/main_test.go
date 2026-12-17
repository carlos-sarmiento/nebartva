package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/httpapi"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/signerservice"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

type integrationAdapter struct {
	mu sync.Mutex
}

func (*integrationAdapter) Name() string { return "ikat" }
func (*integrationAdapter) Publish(context.Context, domain.Request, string) (string, error) {
	return "synthetic-message", nil
}
func (*integrationAdapter) Settle(context.Context, domain.Request, string, string) error { return nil }
func (*integrationAdapter) PublishRelease(context.Context, domain.GrantReleaseRequest, string) (string, error) {
	return "synthetic-release-message", nil
}
func (*integrationAdapter) SettleRelease(context.Context, domain.GrantReleaseRequest, string, string) error {
	return nil
}
func (*integrationAdapter) ParseInteraction([]byte) (channel.Interaction, error) {
	return channel.Interaction{}, errors.New("unused")
}

func decodeMCPText(t *testing.T, response *httptest.ResponseRecorder) (map[string]any, bool) {
	t.Helper()
	var envelope struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil || len(envelope.Result.Content) != 1 {
		t.Fatalf("invalid MCP response: %s", response.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &payload); err != nil {
		t.Fatalf("invalid MCP text payload: %s", response.Body.String())
	}
	return payload, envelope.Result.IsError
}

func TestValidationCallbackAcceptsOnlyFixedCapability(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	service := &canary{validation: map[string]bool{tokenHash(callbackToken): true}}
	requestBody := domain.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "fp", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Requested: domain.Option{Scope: domain.ScopeAgent, Standing: true}}
	encoded, _ := json.Marshal(requestBody)
	request := httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", bytes.NewReader(encoded))
	request.Header.Set("Authorization", "Bearer "+callbackToken)
	response := httptest.NewRecorder()
	service.validate(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	var validation domain.ValidationResponse
	if json.Unmarshal(response.Body.Bytes(), &validation) != nil || !validation.Valid || validation.CanonicalType != "canary.read" {
		t.Fatalf("validation=%#v", validation)
	}
	requestBody.Payload = json.RawMessage(`{"resource":"private"}`)
	encoded, _ = json.Marshal(requestBody)
	request = httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/validate", bytes.NewReader(encoded))
	request.Header.Set("Authorization", "Bearer "+callbackToken)
	response = httptest.NewRecorder()
	service.validate(response, request)
	_ = json.Unmarshal(response.Body.Bytes(), &validation)
	if validation.Valid {
		t.Fatal("non-fixed capability accepted")
	}
}

func TestMCPReadUsesExactRequestAttestationAndFailsClosed(t *testing.T) {
	serviceToken := "service-token-with-at-least-thirty-two-bytes"
	rpc := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canary_read","arguments":{}}}`)
	mode := "deny"
	authorityServer := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/v1/request-authorize" {
			t.Fatalf("path=%s", request.URL.Path)
		}
		if request.Header.Get("Authorization") != "Bearer "+serviceToken {
			t.Fatal("authority request missing transport identity")
		}
		if request.Header.Get("Agent-Session") != "" {
			t.Fatal("legacy agent identity reached the authority")
		}
		var authorization requestattestation.AuthorizationRequest
		if decodeJSON(request, &authorization, 64*1024) != nil {
			t.Fatal("authorization request rejected")
		}
		if authorization.Attestation != "signed-request" || authorization.Observed.PathQuery != "/mcp" || authorization.Observed.BodySHA256 != requestattestation.BodyDigest(rpc) || authorization.Capability.Type != "canary.read" || authorization.Capability.Scope != domain.ScopeSession || authorization.ResponseDetail != "" {
			t.Fatalf("authorization=%#v", authorization)
		}
		response.Header().Set("Content-Type", "application/json")
		switch mode {
		case "deny":
			_ = json.NewEncoder(response).Encode(requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "no_matching_grant"})
		case "allow":
			_ = json.NewEncoder(response).Encode(requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true, GrantID: "grant-1", Scope: domain.ScopeAgent, CorrelationID: "correlation-1"})
		case "malformed":
			_ = json.NewEncoder(response).Encode(requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true})
		case "session-lease":
			expires := int64(1787883600)
			_ = json.NewEncoder(response).Encode(requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: true, GrantID: "grant-2", Scope: domain.ScopeSession, ExpiresAt: &expires})
		case "unavailable":
			writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		default:
			t.Fatalf("mode=%s", mode)
		}
	}))
	defer authorityServer.Close()
	service := &canary{config: canaryConfig{AuthorityURL: authorityServer.URL, ServiceToken: secret(serviceToken), Timeout: duration.Duration(5 * time.Second)}, http: authorityServer.Client()}
	invoke := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rpc))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(nebartvaclient.HeaderName, "signed-request")
		request.Header.Set("Agent-Session", "legacy-token-must-not-propagate")
		response := httptest.NewRecorder()
		service.mcp(response, request)
		return response
	}
	denied := invoke()
	deniedPayload, deniedError := decodeMCPText(t, denied)
	if denied.Code != http.StatusOK || !deniedError || deniedPayload["error"] != "no_matching_grant" {
		t.Fatalf("denied=%s", denied.Body.String())
	}
	mode = "allow"
	allowed := invoke()
	allowedPayload, allowedError := decodeMCPText(t, allowed)
	if allowedError || allowedPayload["value"] != "green" || allowedPayload["grant_id"] != "grant-1" {
		t.Fatalf("allowed=%s", allowed.Body.String())
	}
	mode = "malformed"
	malformed := invoke()
	malformedPayload, malformedError := decodeMCPText(t, malformed)
	if !malformedError || malformedPayload["error"] != "authority_unavailable" {
		t.Fatalf("malformed=%s", malformed.Body.String())
	}
	mode = "session-lease"
	lease := invoke()
	leasePayload, leaseError := decodeMCPText(t, lease)
	if leaseError || leasePayload["value"] != "green" || leasePayload["grant_id"] != "grant-2" {
		t.Fatalf("session-scoped allow was vetoed: %s", lease.Body.String())
	}
	mode = "unavailable"
	unavailable := invoke()
	unavailablePayload, unavailableError := decodeMCPText(t, unavailable)
	if !unavailableError || unavailablePayload["error"] != "authority_unavailable" {
		t.Fatalf("unavailable=%s", unavailable.Body.String())
	}
}

func TestMCPReadRejectsInvalidAttestationHeaders(t *testing.T) {
	serviceToken := "service-token-with-at-least-thirty-two-bytes"
	authorityServer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("invalid attestation header reached the authority")
	}))
	defer authorityServer.Close()
	service := &canary{config: canaryConfig{AuthorityURL: authorityServer.URL, ServiceToken: secret(serviceToken), Timeout: duration.Duration(5 * time.Second)}, http: authorityServer.Client()}
	rpc := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canary_read","arguments":{}}}`
	cases := map[string][]string{
		"missing":    nil,
		"duplicate":  {"one", "two"},
		"whitespace": {" signed-request"},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(rpc))
			request.Header.Set("Content-Type", "application/json")
			if values != nil {
				request.Header[nebartvaclient.HeaderName] = values
			}
			response := httptest.NewRecorder()
			service.mcp(response, request)
			payload, isError := decodeMCPText(t, response)
			if !isError || payload["error"] != "request_attestation_invalid" {
				t.Fatalf("response=%s", response.Body.String())
			}
		})
	}
}

func TestCanaryContractFixture(t *testing.T) {
	path := filepath.Join(t.TempDir(), "canary-config.yaml")
	fixture, err := os.ReadFile("../../contracts/v1/canary-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, fixture, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AuthorityURL != "https://nebartva.example.test" || cfg.Timeout.Std() != 5*time.Second {
		t.Fatalf("config=%#v", cfg)
	}
	for _, timeout := range []string{"timeout_seconds: 5", "timeout: 5", "timeout: 0s", "timeout: 31s", "timeout: 1500ms"} {
		candidate := strings.Replace(string(fixture), `timeout: "5s"`, timeout, 1)
		if err := os.WriteFile(path, []byte(candidate), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Fatalf("accepted %q", timeout)
		}
	}
}

func TestDisposableRequestAttestationCanaryPath(t *testing.T) {
	now := time.Now().UTC()
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(nil)
	signerPublic, signerPrivate, _ := ed25519.GenerateKey(nil)
	serviceToken := "synthetic-canary-service-token-with-32-bytes"
	callbackToken := "synthetic-canary-callback-token-with-32-bytes"
	fingerprintKey := base64.RawURLEncoding.EncodeToString([]byte("synthetic-session-fingerprint-key-32"))
	replayKey := base64.RawURLEncoding.EncodeToString([]byte("synthetic-replay-fingerprint-key-32"))
	validationService := &canary{validation: map[string]bool{tokenHash(callbackToken): true}}
	validationServer := httptest.NewTLSServer(http.HandlerFunc(validationService.validate))
	defer validationServer.Close()
	previousTransport := http.DefaultTransport
	http.DefaultTransport = validationServer.Client().Transport
	defer func() { http.DefaultTransport = previousTransport }()
	dataDir := t.TempDir()
	cfg := &config.Config{
		Server:             config.ServerConfig{PublicBind: "127.0.0.1:0", ServiceBind: "127.0.0.1:0", DataDir: dataDir, PublicOrigin: "https://nebartva.example.test"},
		Identity:           config.IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(5 * time.Second), SessionFingerprintKey: config.Secret(fingerprintKey)},
		RequestAttestation: &config.RequestAttestationConfig{FutureClockSkew: duration.Duration(5 * time.Second), ReplayFingerprintKey: config.Secret(replayKey), Signers: []config.RequestSignerConfig{{ID: "local", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(signerPublic)}, AllowedAgents: []string{"agent-a"}, AllowedRuntimes: []string{"openclaw-host"}}}},
		Requests:           config.RequestConfig{Lifetime: duration.Duration(24 * 60 * 60 * time.Second), MaximumPurposeBytes: 1000, MaximumPayloadBytes: 16 * 1024, MaximumPayloadDepth: 16, MaximumApprovalOptions: 8},
		Audit:              config.AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day), PruneBatchSize: 1000},
		Browser:            config.BrowserConfig{Host: "nebartva.example.test", Issuer: "https://id.example.test", TrustedProxyIPs: []string{"127.0.0.1"}, AllowedGroups: []string{"admins"}},
		Agents:             []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(agentPublic)}}},
		Services:           []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: validationServer.URL, ValidationCallbackToken: config.Secret(callbackToken)}},
	}
	persistent, err := store.Open(t.Context(), dataDir)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	grantAuthority := authority.New(cfg, persistent, &integrationAdapter{})
	api, err := httpapi.New(cfg, grantAuthority)
	if err != nil {
		t.Fatal(err)
	}
	authorityServer := httptest.NewTLSServer(api.ServiceHandler())
	cfg.Server.PublicOrigin = authorityServer.URL
	authorityOpen := true
	defer func() {
		if authorityOpen {
			authorityServer.Close()
		}
	}()
	resource := &canary{config: canaryConfig{AuthorityURL: authorityServer.URL, ServiceToken: secret(serviceToken), Timeout: duration.Duration(5 * time.Second)}, http: authorityServer.Client()}

	socketPath := filepath.Join(t.TempDir(), "request-signer.sock")
	signerConfig := &signerservice.Config{Version: requestattestation.SignerProtocolVersion, SocketPath: socketPath, SignerID: "local", AttestationLifetime: duration.Duration(45 * time.Second), FutureClockSkew: duration.Duration(5 * time.Second), MaximumRequestBytes: 2 * 1024 * 1024, MaximumBodyBytes: 1024 * 1024, AuthorityURL: authorityServer.URL, Runtimes: []signerservice.RuntimeConfig{{ID: "openclaw-host", AllowedUIDs: []uint32{uint32(os.Getuid())}}}}
	// Both fixture TLS servers use httptest's certificate.
	http.DefaultTransport = authorityServer.Client().Transport
	signerContext, stopSigner := context.WithCancel(context.Background())
	signerDone := make(chan error, 1)
	signerStopped := false
	go func() {
		signerDone <- signerservice.New(signerConfig, signerPrivate, requestattestation.KeyID(signerPublic)).Serve(signerContext)
	}()
	defer func() {
		if !signerStopped {
			stopSigner()
			<-signerDone
		}
	}()
	for attempt := 0; attempt < 100; attempt++ {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	localClaims := requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "agent-a", SessionID: "sensitive-raw-session-id", RuntimeID: "openclaw-host", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(5 * time.Minute).Unix(), Audience: requestattestation.LocalAudience}
	approvalChannel := domain.Channel{Adapter: "ikat", Target: "synthetic-channel"}
	assertion, err := requestattestation.SignLocalAssertion(agentPrivate, localClaims)
	if err != nil {
		t.Fatal(err)
	}
	signerClient := &nebartvaclient.Client{SocketPath: socketPath, Assertion: func() string { return assertion }, Timeout: 5 * time.Second}
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canary_read","arguments":{}}}`)
	attest := func() nebartvaclient.Result {
		headers := http.Header{"Content-Type": []string{"application/json"}}
		result, err := signerClient.Attest(t.Context(), "canary", http.MethodPost, "/mcp", headers, body, "")
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	invoke := func(token string, wireBody []byte) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(wireBody))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(nebartvaclient.HeaderName, token)
		response := httptest.NewRecorder()
		resource.mcp(response, request)
		return response
	}
	noGrantToken := attest()
	noGrant := invoke(noGrantToken.Attestation, body)
	noGrantPayload, noGrantError := decodeMCPText(t, noGrant)
	if noGrant.Code != http.StatusOK || !noGrantError || noGrantPayload["error"] != "no_matching_grant" {
		t.Fatalf("no grant: %d %s", noGrant.Code, noGrant.Body.String())
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: identity.Fingerprint(cfg.FingerprintKey(), localClaims.SessionID), IssuedAt: now}
	standing := true
	grantRequest, err := grantAuthority.RequestGrant(t.Context(), principal, approvalChannel, domain.GrantRequestInput{Purpose: "Disposable Canary proof", ServiceID: "canary", Type: "canary.read", Payload: fixedPayload, Scope: domain.ScopeAgent, Standing: &standing}, "service", nil)
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := grantAuthority.OperatorSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	nonce := ""
	for _, pending := range snapshot.PendingRequests {
		if pending["id"] == grantRequest.RequestID {
			nonce, _ = pending["decision_nonce"].(string)
		}
	}
	if nonce == "" {
		t.Fatal("operator nonce missing")
	}
	if err := grantAuthority.OperatorDecide(t.Context(), grantRequest.RequestID, nonce, "approver", 0, true, false); err != nil {
		t.Fatal(err)
	}
	deniedRetry := invoke(noGrantToken.Attestation, body)
	deniedRetryPayload, deniedRetryError := decodeMCPText(t, deniedRetry)
	if !deniedRetryError || deniedRetryPayload["error"] != "no_matching_grant" || deniedRetryPayload["retry"] != true {
		t.Fatalf("denied retry: %d %s", deniedRetry.Code, deniedRetry.Body.String())
	}
	allowedToken := attest()
	allowed := invoke(allowedToken.Attestation, body)
	allowedPayload, allowedError := decodeMCPText(t, allowed)
	if allowed.Code != http.StatusOK || allowedError || allowedPayload["value"] != "green" || allowedPayload["retry"] != false {
		t.Fatalf("allowed: %d %s", allowed.Code, allowed.Body.String())
	}
	retry := invoke(allowedToken.Attestation, body)
	retryPayload, retryError := decodeMCPText(t, retry)
	if retry.Code != http.StatusOK || retryError || retryPayload["value"] != "green" || retryPayload["retry"] != true {
		t.Fatalf("retry: %d %s", retry.Code, retry.Body.String())
	}
	mutatedBody := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canary_read","arguments":{ }}}`)
	mutated := invoke(allowedToken.Attestation, mutatedBody)
	mutatedPayload, mutatedError := decodeMCPText(t, mutated)
	if mutated.Code != http.StatusOK || !mutatedError || mutatedPayload["error"] != "request_binding_mismatch" {
		t.Fatalf("mutation: %d %s", mutated.Code, mutated.Body.String())
	}
	replacement := "A"
	if strings.HasSuffix(allowedToken.Attestation, replacement) {
		replacement = "B"
	}
	badToken := allowedToken.Attestation[:len(allowedToken.Attestation)-1] + replacement
	bad := invoke(badToken, body)
	badPayload, badError := decodeMCPText(t, bad)
	if bad.Code != http.StatusOK || !badError || badPayload["error"] != "request_attestation_invalid" {
		t.Fatalf("bad token: %d %s", bad.Code, bad.Body.String())
	}
	grants, err := grantAuthority.GrantStatus(t.Context(), principal)
	if err != nil || len(grants) != 1 {
		t.Fatalf("grants=%#v error=%v", grants, err)
	}
	grantID := grants[0].ID
	if err := grantAuthority.Revoke(t.Context(), grantID, "human", "approver", "integration proof"); err != nil {
		t.Fatal(err)
	}
	postRevocationRetry := invoke(allowedToken.Attestation, body)
	postRevocationRetryPayload, postRevocationRetryError := decodeMCPText(t, postRevocationRetry)
	if postRevocationRetryError || postRevocationRetryPayload["value"] != "green" || postRevocationRetryPayload["retry"] != true {
		t.Fatalf("post-revocation retry: %d %s", postRevocationRetry.Code, postRevocationRetry.Body.String())
	}
	revoked := invoke(attest().Attestation, body)
	revokedPayload, revokedError := decodeMCPText(t, revoked)
	if revoked.Code != http.StatusOK || !revokedError || revokedPayload["error"] != "no_matching_grant" {
		t.Fatalf("revoked: %d %s", revoked.Code, revoked.Body.String())
	}
	for _, name := range []string{"nebartva.db", "nebartva.db-wal"} {
		data, _ := os.ReadFile(filepath.Join(dataDir, name))
		if bytes.Contains(data, []byte(assertion)) || bytes.Contains(data, []byte(localClaims.SessionID)) {
			t.Fatalf("raw credential persisted in %s", name)
		}
	}
	stopSigner()
	if err := <-signerDone; err != nil {
		t.Fatal(err)
	}
	signerStopped = true
	if _, err := signerClient.Attest(t.Context(), "canary", http.MethodPost, "/mcp", http.Header{"Content-Type": []string{"application/json"}}, body, ""); err == nil {
		t.Fatal("signer outage did not fail closed")
	}
	authorityServer.Close()
	authorityOpen = false
	authorityOutage := invoke(allowedToken.Attestation, body)
	authorityOutagePayload, authorityOutageError := decodeMCPText(t, authorityOutage)
	if authorityOutage.Code != http.StatusOK || !authorityOutageError || authorityOutagePayload["error"] != "authority_unavailable" {
		t.Fatalf("authority outage: %d %s", authorityOutage.Code, authorityOutage.Body.String())
	}
}

func TestRevocationPushIsAuthenticatedAndAcknowledged(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	service := &canary{validation: map[string]bool{tokenHash(callbackToken): true}}
	for token, status := range map[string]int{callbackToken: http.StatusNoContent, "wrong-token-with-at-least-thirty-two-bytes": http.StatusUnauthorized} {
		request := httptest.NewRequest(http.MethodPost, "/.well-known/nebartva/revocations", bytes.NewReader([]byte(`{"grant_id":"grant-1","revoked_at":1,"reason":"done"}`)))
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		service.revoked(response, request)
		if response.Code != status {
			t.Fatalf("status=%d want %d", response.Code, status)
		}
	}
}
