package contracts_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/signerservice"
	"gopkg.in/yaml.v3"
)

func TestV1JSONContractsDecodeStrictly(t *testing.T) {
	cases := []struct {
		name        string
		destination func() any
	}{
		{"validation-request.json", func() any { return &domain.ValidationRequest{} }},
		{"validation-response.json", func() any { return &domain.ValidationResponse{} }},
		{"service-grant-request.json", func() any { return &domain.GrantRequestInput{} }},
		{"service-grant-request-deadline.json", func() any { return &domain.GrantRequestInput{} }},
		{"authorize-request.json", func() any { return &authority.AuthorizeInput{} }},
		{"authorize-request-coverage.json", func() any { return &authority.AuthorizeInput{} }},
		{"grant-status-active.json", func() any { return &domain.GrantStatus{} }},
		{"grant-status-revoked.json", func() any { return &domain.GrantStatus{} }},
		{"grant-revocation-notification.json", func() any { return &domain.GrantRevocationNotification{} }},
		{"authorize-allow.json", func() any { return &domain.AuthorizationResult{} }},
		{"authorize-deny.json", func() any { return &domain.AuthorizationResult{} }},
		{"authorize-allow-coverage.json", func() any { return &domain.AuthorizationResult{} }},
		{"local-session-assertion.json", func() any { return &requestattestation.LocalAssertionClaims{} }},
		{"local-session-assertion-channel.json", func() any { return &requestattestation.LocalAssertionClaims{} }},
		{"signing-keys.json", func() any { return &requestattestation.SigningKeys{} }},
		{"signer-socket-request.json", func() any { return &requestattestation.SignerRequest{} }},
		{"signer-socket-response.json", func() any { return &requestattestation.SignerResponse{} }},
		{"signer-socket-request-rejected.json", func() any { return &requestattestation.ErrorResponse{} }},
		{"request-attestation.json", func() any { return &requestattestation.AttestationClaims{} }},
		{"relayed-attestation.json", func() any { return &requestattestation.RelayedAttestationClaims{} }},
		{"approval-session-assertion-operator.json", func() any { return &requestattestation.ApprovalProofClaims{} }},
		{"approval-session-assertion-webhook.json", func() any { return &requestattestation.ApprovalProofClaims{} }},
		{"webhook-approval-requested.json", func() any { return &channel.WebhookNotification{} }},
		{"webhook-approval-settled.json", func() any { return &channel.WebhookNotification{} }},
		{"request-authorization-request.json", func() any { return &requestattestation.AuthorizationRequest{} }},
		{"request-authorization-request-coverage.json", func() any { return &requestattestation.AuthorizationRequest{} }},
		{"request-authorization-request-principal.json", func() any { return &requestattestation.AuthorizationRequest{} }},
		{"request-authorization-allow-principal.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-request-session-id.json", func() any { return &requestattestation.AuthorizationRequest{} }},
		{"request-authorization-allow-session-id.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-session-id-refused.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authentication-session-id-refused.json", func() any { return &requestattestation.AuthenticationResponse{} }},
		{"request-authorization-request-principal-on-denial.json", func() any { return &requestattestation.AuthorizationRequest{} }},
		{"request-authorization-deny-principal.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-principal-on-denial-refused.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-allow-coverage.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-allow.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-deny.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-exact-retry.json", func() any { return &requestattestation.AuthorizationResponse{} }},
		{"request-authorization-conflicting-replay.json", func() any { return &requestattestation.AuthorizationResponse{} }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			data := fixture(t, test.name)
			if err := strictDecode(data, test.destination()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Deployed services decode authorization answers strictly, so the default
// responses keep the original V1 field set; coverage fields appear only in
// the opt-in fixtures, whose requests carry response_detail "coverage".
func TestAuthorizationCoverageFieldsAreOptIn(t *testing.T) {
	coverage := []string{"covered_by", "standing", "overridden"}
	for _, name := range []string{"authorize-allow.json", "authorize-deny.json", "request-authorization-allow.json", "request-authorization-deny.json", "request-authorization-exact-retry.json", "request-authorization-conflicting-replay.json"} {
		object := fixtureObject(t, name)
		for _, key := range coverage {
			if _, present := object[key]; present {
				t.Fatalf("%s carries opt-in field %s", name, key)
			}
		}
	}
	for _, name := range []string{"authorize-allow-coverage.json", "request-authorization-allow-coverage.json"} {
		object := fixtureObject(t, name)
		for _, key := range coverage {
			if _, present := object[key]; !present {
				t.Fatalf("%s lacks coverage field %s", name, key)
			}
		}
	}
	var legacy authority.AuthorizeInput
	if err := strictDecode(fixture(t, "authorize-request-coverage.json"), &legacy); err != nil || legacy.Scope != "" || legacy.ResponseDetail != domain.ResponseDetailCoverage {
		t.Fatalf("legacy coverage request=%#v err=%v", legacy, err)
	}
	for name, wantDetail := range map[string]string{"request-authorization-request.json": "", "request-authorization-request-coverage.json": domain.ResponseDetailCoverage} {
		var request requestattestation.AuthorizationRequest
		if err := strictDecode(fixture(t, name), &request); err != nil || requestattestation.ValidateCapability(request.Capability) != nil || request.Capability.EffectiveScope() != domain.ScopeSession || request.ResponseDetail != wantDetail {
			t.Fatalf("%s=%#v err=%v", name, request, err)
		}
	}
}

// The verified principal, like coverage, appears only when the request opted
// in with include_principal.
func TestPrincipalIsOptIn(t *testing.T) {
	var request requestattestation.AuthorizationRequest
	if err := strictDecode(fixture(t, "request-authorization-request-principal.json"), &request); err != nil || !request.IncludePrincipal {
		t.Fatalf("principal request=%#v err=%v", request, err)
	}
	var response requestattestation.AuthorizationResponse
	if err := strictDecode(fixture(t, "request-authorization-allow-principal.json"), &response); err != nil || response.Principal == nil || response.Principal.AgentID != "agent-a" || response.Principal.RelayID != "ilekun" {
		t.Fatalf("principal response=%#v err=%v", response, err)
	}
	if _, present := fixtureObject(t, "request-authorization-request.json")["include_principal"]; present {
		t.Fatal("default request opts into the principal")
	}
	for _, name := range []string{"request-authorization-allow.json", "request-authorization-allow-coverage.json", "request-authorization-deny.json", "request-authorization-exact-retry.json"} {
		if _, present := fixtureObject(t, name)["principal"]; present {
			t.Fatalf("%s carries a principal without opting in", name)
		}
	}
}

// The raw session ID is a further opt-in on top of the principal, and a
// refusal carries a specific reason and no principal.
func TestSessionIDIsOptIn(t *testing.T) {
	var request requestattestation.AuthorizationRequest
	if err := strictDecode(fixture(t, "request-authorization-request-session-id.json"), &request); err != nil || !request.IncludePrincipal || !request.IncludeSessionID {
		t.Fatalf("session ID request=%#v err=%v", request, err)
	}
	var response requestattestation.AuthorizationResponse
	if err := strictDecode(fixture(t, "request-authorization-allow-session-id.json"), &response); err != nil || response.Principal == nil || response.Principal.SessionID == "" || response.Principal.SessionFingerprint == "" {
		t.Fatalf("session ID response=%#v err=%v", response, err)
	}
	for _, name := range []string{"request-authorization-request.json", "request-authorization-request-principal.json"} {
		if _, present := fixtureObject(t, name)["include_session_id"]; present {
			t.Fatalf("%s opts into the session ID", name)
		}
	}
	var principal map[string]json.RawMessage
	if err := json.Unmarshal(fixtureObject(t, "request-authorization-allow-principal.json")["principal"], &principal); err != nil {
		t.Fatal(err)
	}
	if _, present := principal["session_id"]; present {
		t.Fatal("principal carries the session ID without opting in")
	}
	var refused requestattestation.AuthorizationResponse
	if err := strictDecode(fixture(t, "request-authorization-session-id-refused.json"), &refused); err != nil || refused.Allowed || refused.Retry || refused.Principal != nil || refused.Reason != requestattestation.SessionIDNotPermittedReason {
		t.Fatalf("authorization refusal=%#v err=%v", refused, err)
	}
	var refusedAuthentication requestattestation.AuthenticationResponse
	if err := strictDecode(fixture(t, "request-authentication-session-id-refused.json"), &refusedAuthentication); err != nil || refusedAuthentication.Authenticated || refusedAuthentication.Retry || refusedAuthentication.Principal != nil || refusedAuthentication.Reason != requestattestation.SessionIDNotPermittedReason {
		t.Fatalf("authentication refusal=%#v err=%v", refusedAuthentication, err)
	}
}

// A principal on a denial is a further opt-in, answered only to a permitted
// relay; its refusal carries a specific reason.
func TestPrincipalOnDenialIsOptIn(t *testing.T) {
	var request requestattestation.AuthorizationRequest
	if err := strictDecode(fixture(t, "request-authorization-request-principal-on-denial.json"), &request); err != nil || !request.IncludePrincipal || !request.IncludePrincipalOnDenial {
		t.Fatalf("request=%#v err=%v", request, err)
	}
	var denial requestattestation.AuthorizationResponse
	if err := strictDecode(fixture(t, "request-authorization-deny-principal.json"), &denial); err != nil || denial.Allowed || denial.Principal == nil || denial.Principal.AgentID == "" {
		t.Fatalf("denial=%#v err=%v", denial, err)
	}
	var refused requestattestation.AuthorizationResponse
	if err := strictDecode(fixture(t, "request-authorization-principal-on-denial-refused.json"), &refused); err != nil || refused.Allowed || refused.Principal != nil || refused.Reason != requestattestation.PrincipalOnDenialNotPermittedReason {
		t.Fatalf("refusal=%#v err=%v", refused, err)
	}
	if _, present := fixtureObject(t, "request-authorization-request-principal.json")["include_principal_on_denial"]; present {
		t.Fatal("principal request opts into denial principals")
	}
}

func fixtureObject(t *testing.T, name string) map[string]json.RawMessage {
	t.Helper()
	var object map[string]json.RawMessage
	if err := json.Unmarshal(fixture(t, name), &object); err != nil {
		t.Fatal(err)
	}
	return object
}

func TestV1ConfigurationAndOpenClawContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nebartva-config.yaml")
	if err := os.WriteFile(path, fixture(t, "nebartva-config.yaml"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Audit.AuthorizationRetention.Std() != 90*24*time.Hour || cfg.TokenMaxAge() != time.Hour || cfg.RequestLifetimeSeconds() != 86400 || cfg.FutureClockSkew() != 30*time.Second || cfg.AttestationFutureClockSkew() != 5*time.Second || cfg.ValidationTimeout() != config.DefaultValidationTimeout || cfg.RequestAttestation == nil || len(cfg.RequestAttestation.Signers) != 2 || len(cfg.Services) != 2 || cfg.Services[0].CallbackOrigin != "https://canary.example.test" || cfg.Services[1].CallbackOrigin != "https://ilekun.example.test" || cfg.Authorization.RejectAgentScopeChecks {
		t.Fatalf("configuration=%#v", cfg)
	}
	if len(cfg.PrincipalIssuers) != 1 || cfg.PrincipalIssuers[0].AgentIDPrefix != "ilekun." || cfg.PrincipalIssuers[0].RuntimeID != "ilekun" || !cfg.RequestAttestation.Signers[1].AllowRelay {
		t.Fatalf("configuration=%#v", cfg)
	}
	// Both sections are optional: configurations written before them load
	// unchanged.
	legacy := *cfg
	legacy.PrincipalIssuers = nil
	attestation := *cfg.RequestAttestation
	attestation.Signers[1].AllowRelay = false
	legacy.RequestAttestation = &attestation
	if err := legacy.Validate(); err != nil {
		t.Fatalf("configuration without issuers or relays rejected: %v", err)
	}
	var environment struct {
		MCPServer struct {
			Transport     string   `json:"transport"`
			Command       string   `json:"command"`
			Args          []string `json:"args"`
			AgentIdentity bool     `json:"agentIdentity"`
		} `json:"mcp_server"`
		Trusted   map[string]string `json:"trusted_environment"`
		Forbidden []string          `json:"forbidden_environment"`
	}
	if err := strictDecode(fixture(t, "openclaw-environment.json"), &environment); err != nil {
		t.Fatal(err)
	}
	if !environment.MCPServer.AgentIdentity || environment.Trusted["AGENT_SESSION_TOKEN_FILE"] == "" {
		t.Fatal("identity file contract missing")
	}
	if len(environment.MCPServer.Args) != 5 || environment.MCPServer.Args[0] != "https://nebartva.example.test/mcp" || environment.MCPServer.Args[2] != "authority" || environment.MCPServer.Args[4] != "legacy-v1" {
		t.Fatal("proxy invocation contract missing")
	}
	if _, present := environment.Trusted["AGENT_SESSION_TOKEN"]; present {
		t.Fatal("raw identity present in environment fixture")
	}
	if environment.Trusted["NEBARTVA_SESSION_ASSERTION"] == "" || environment.Trusted["NEBARTVA_APPROVAL_ASSERTION"] == "" || environment.Trusted["NEBARTVA_REQUEST_SIGNER_SOCKET"] != "/run/nebartva/request-signer.sock" {
		t.Fatal("request-attestation identity contract missing")
	}

	var signerConfig signerservice.Config
	decoder := yaml.NewDecoder(bytes.NewReader(fixture(t, "request-signer-config.yaml")))
	decoder.KnownFields(true)
	if err := decoder.Decode(&signerConfig); err != nil || signerConfig.Validate() != nil {
		t.Fatalf("signer configuration fixture rejected: %v", err)
	}
	if signerConfig.AttestationLifetime.Std() != 45*time.Second || signerConfig.FutureClockSkew.Std() != 5*time.Second {
		t.Fatalf("signer durations=%s, %s", signerConfig.AttestationLifetime, signerConfig.FutureClockSkew)
	}
}

func TestRequestAttestationFixturesAreExecutable(t *testing.T) {
	var local requestattestation.LocalAssertionClaims
	if err := strictDecode(fixture(t, "local-session-assertion.json"), &local); err != nil || requestattestation.ValidateLocalClaims(local) != nil {
		t.Fatal("local assertion claims fixture invalid")
	}
	if local.ApprovalChannel != nil {
		t.Fatal("headless local assertion fixture carries a channel")
	}
	var channelLocal requestattestation.LocalAssertionClaims
	if err := strictDecode(fixture(t, "local-session-assertion-channel.json"), &channelLocal); err != nil || requestattestation.ValidateLocalClaims(channelLocal) != nil || channelLocal.ApprovalChannel == nil || channelLocal.ApprovalChannel.Adapter != "ikat" {
		t.Fatal("local assertion with approval channel fixture invalid")
	}
	var approval requestattestation.ApprovalProofClaims
	if err := strictDecode(fixture(t, "approval-session-assertion.json"), &approval); err != nil || requestattestation.ValidateApprovalProofClaims(approval) != nil || approval.ApprovalChannel == nil {
		t.Fatal("approval proof claims fixture invalid")
	}
	var operatorApproval requestattestation.ApprovalProofClaims
	if err := strictDecode(fixture(t, "approval-session-assertion-operator.json"), &operatorApproval); err != nil || requestattestation.ValidateApprovalProofClaims(operatorApproval) != nil || operatorApproval.ApprovalChannel == nil || operatorApproval.ApprovalChannel.Adapter != "operator" || !requestattestation.ValidAgentID(operatorApproval.AgentID) {
		t.Fatal("operator-channel approval proof fixture invalid")
	}
	var webhookApproval requestattestation.ApprovalProofClaims
	if err := strictDecode(fixture(t, "approval-session-assertion-webhook.json"), &webhookApproval); err != nil || requestattestation.ValidateApprovalProofClaims(webhookApproval) != nil || webhookApproval.ApprovalChannel == nil || webhookApproval.ApprovalChannel.Adapter != "webhook" || webhookApproval.ApprovalChannel.Target != "pager" {
		t.Fatal("webhook-channel approval proof fixture invalid")
	}
	var relayed requestattestation.RelayedAttestationClaims
	if err := strictDecode(fixture(t, "relayed-attestation.json"), &relayed); err != nil || requestattestation.ValidateRelayedClaims(relayed) != nil {
		t.Fatal("relayed attestation fixture invalid")
	}
	var signerRequest requestattestation.SignerRequest
	if err := strictDecode(fixture(t, "signer-socket-request.json"), &signerRequest); err != nil {
		t.Fatal(err)
	}
	body, err := signerRequest.Body(1024)
	if err != nil || string(body) != `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"canary_read","arguments":{}}}` {
		t.Fatalf("body=%q error=%v", body, err)
	}
	var attestation requestattestation.AttestationClaims
	if err := strictDecode(fixture(t, "request-attestation.json"), &attestation); err != nil || requestattestation.ValidateAttestationClaims(attestation) != nil {
		t.Fatal("request attestation fixture invalid")
	}
	expectedBinding := requestattestation.RequestBinding{Method: signerRequest.Method, PathQuery: signerRequest.PathQuery, Headers: signerRequest.Headers, BodySHA256: requestattestation.BodyDigest(body), IdempotencyKey: signerRequest.IdempotencyKey}
	if !requestattestation.EqualBinding(attestation.Request, expectedBinding) {
		t.Fatal("signer request and attestation fixtures disagree")
	}
	var authorization requestattestation.AuthorizationRequest
	if err := strictDecode(fixture(t, "request-authorization-request.json"), &authorization); err != nil || !requestattestation.EqualBinding(authorization.Observed, attestation.Request) {
		t.Fatal("attestation and authorization fixtures disagree")
	}
}

func TestRustPackageContractFixturesMatchV1(t *testing.T) {
	for _, name := range []string{
		"request-attestation.json",
		"request-authorization-request.json",
		"request-authorization-request-coverage.json",
		"request-authorization-allow.json",
		"request-authorization-allow-coverage.json",
		"grant-status-active.json",
		"grant-status-revoked.json",
		"grant-revocation-notification.json",
	} {
		packaged, err := os.ReadFile(filepath.Join("..", "rust", "nebartva-client", "tests", "fixtures", name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(packaged, fixture(t, name)) {
			t.Fatalf("Rust package fixture %s drifted from contracts/v1", name)
		}
	}
}

func TestV1IkatInteractionFixture(t *testing.T) {
	adapter, err := channel.NewIkat(config.IkatConfig{BaseURL: "https://ikat.example.test", BotUserID: "synthetic-nebartva-bot", BotToken: "synthetic-ikat-token-32-bytes-minimum-value", ApproverUserIDs: []string{"synthetic-approver"}})
	if err != nil {
		t.Fatal(err)
	}
	interaction, err := adapter.ParseInteraction(fixture(t, "ikat-interaction.json"))
	if err != nil {
		t.Fatal(err)
	}
	if interaction.RequestID != "synthetic-request" || !interaction.Approve || interaction.ActorID != "synthetic-approver" {
		t.Fatalf("interaction=%#v", interaction)
	}
}

func TestWorkflowYAMLParses(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("workflow discovery: paths=%v err=%v", paths, err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
	}
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("v1", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func strictDecode(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

// The webhook signature fixture is what a receiver implements against: the
// lowercase hex HMAC-SHA256, keyed with the secret's bytes, of the timestamp,
// ".", and the exact body. The body is the compact form of the
// approval.requested fixture, which is what Nebartva sends for that request.
func TestWebhookSignatureFixture(t *testing.T) {
	var signed struct {
		SigningSecret string `json:"signing_secret"`
		Timestamp     string `json:"timestamp"`
		Body          string `json:"body"`
		Signature     string `json:"signature"`
	}
	if err := strictDecode(fixture(t, "webhook-signature.json"), &signed); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, []byte(signed.SigningSecret))
	mac.Write([]byte(signed.Timestamp + "." + signed.Body))
	if want := "v1=" + hex.EncodeToString(mac.Sum(nil)); signed.Signature != want {
		t.Fatalf("fixture signature=%q, recomputed %q", signed.Signature, want)
	}
	if got := channel.SignWebhook([]byte(signed.SigningSecret), signed.Timestamp, []byte(signed.Body)); got != signed.Signature {
		t.Fatalf("SignWebhook=%q, fixture %q", got, signed.Signature)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, fixture(t, "webhook-approval-requested.json")); err != nil || compact.String() != signed.Body {
		t.Fatalf("signed body is not the compact approval.requested fixture: %v", err)
	}
	var notification channel.WebhookNotification
	if err := strictDecode([]byte(signed.Body), &notification); err != nil {
		t.Fatal(err)
	}
	encoded, err := channel.EncodeWebhookNotification(notification)
	if err != nil || string(encoded) != signed.Body {
		t.Fatalf("Nebartva would not send the fixture body byte for byte: %s", encoded)
	}
	if notification.Version != channel.WebhookVersion || notification.Event != channel.WebhookEventApprovalRequested || notification.Request == nil || notification.Request.Untrusted.Purpose == "" {
		t.Fatalf("notification=%#v", notification)
	}
	var settled channel.WebhookNotification
	if err := strictDecode(fixture(t, "webhook-approval-settled.json"), &settled); err != nil || settled.Event != channel.WebhookEventApprovalSettled || settled.Decision == nil || settled.Decision.State != "approved" {
		t.Fatalf("settled fixture=%#v err=%v", settled, err)
	}
}
