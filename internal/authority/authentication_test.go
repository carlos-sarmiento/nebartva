package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestAuthenticationWithoutGrantAndTampering(t *testing.T) {
	agentPub, agentKey, _ := ed25519.GenerateKey(nil)
	signerPub, signerKey, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Truncate(time.Second)
	cfg := &config.Config{
		Identity:           config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))},
		Requests:           config.RequestConfig{MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16},
		Agents:             []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(agentPub)}}},
		Services:           []config.ServiceConfig{{ID: "canary", Enabled: true, CallbackOrigin: "https://canary.test", ServiceTokens: []config.Secret{config.Secret("service-token-with-at-least-32-bytes")}}},
		RequestAttestation: &config.RequestAttestationConfig{ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), Signers: []config.RequestSignerConfig{{ID: "signer", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(signerPub)}, AllowedRuntimes: []string{"runtime"}}}},
	}
	db, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	a := New(cfg, db)
	a.now = func() time.Time { return now }
	service, err := db.AuthenticateService(t.Context(), "service-token-with-at-least-32-bytes")
	if err != nil {
		t.Fatal(err)
	}
	binding := requestattestation.RequestBinding{Method: "POST", PathQuery: "/mcp", Headers: map[string]string{"content-type": "application/json"}, BodySHA256: requestattestation.BodyDigest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))}
	makeInput := func(jti string) requestattestation.AuthenticationRequest {
		assertion, err := requestattestation.SignLocalAssertion(agentKey, requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "agent-a", SessionID: "session", RuntimeID: "runtime", Audience: requestattestation.LocalAudience, IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		token, err := requestattestation.SignAttestation(signerKey, requestattestation.KeyID(signerPub), requestattestation.AttestationClaims{Version: requestattestation.AttestationVersion, SignerID: "signer", Assertion: assertion, ServiceID: "canary", Request: binding, JTI: jti, IssuedAt: now.Unix(), ExpiresAt: now.Add(30 * time.Second).Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: token, Observed: binding}
	}
	input := makeInput("authentication-test-request-0001")
	authenticated, err := a.AuthenticateAttested(t.Context(), service, input)
	if err != nil || !authenticated.Authenticated || authenticated.AgentID != "agent-a" || authenticated.Retry {
		t.Fatalf("authentication failed: %+v %v", authenticated, err)
	}
	repeated, err := a.AuthenticateAttested(t.Context(), service, input)
	if err != nil || repeated.Authenticated || !repeated.Retry {
		t.Fatalf("replay accepted: %+v %v", repeated, err)
	}
	denied, err := a.AuthorizeAttested(t.Context(), service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: input.Attestation, Observed: input.Observed, Capability: requestattestation.Capability{Type: "canary.access", Payload: []byte(`{"resource":"canary"}`), Scope: domain.ScopeAgent}})
	if err != nil || denied.Allowed || denied.Reason != "replay_conflict" {
		t.Fatalf("authentication reused as authorization: %+v %v", denied, err)
	}
	fresh := makeInput("authentication-test-request-0002")
	denied, err = a.AuthorizeAttested(t.Context(), service, requestattestation.AuthorizationRequest{Version: requestattestation.AuthorizationVersion, Attestation: fresh.Attestation, Observed: fresh.Observed, Capability: requestattestation.Capability{Type: "canary.access", Payload: []byte(`{"resource":"canary"}`), Scope: domain.ScopeAgent}})
	if err != nil || denied.Allowed || denied.Reason != "no_matching_grant" {
		t.Fatalf("execution without grant: %+v %v", denied, err)
	}
	for _, kind := range []string{"body", "path", "method", "signature", "service", "expired"} {
		t.Run(kind, func(t *testing.T) {
			bad := makeInput("authentication-tamper-" + kind)
			target := service
			switch kind {
			case "body":
				bad.Observed.BodySHA256 = requestattestation.BodyDigest([]byte(`{"method":"tools/call"}`))
			case "path":
				bad.Observed.PathQuery = "/upload"
			case "method":
				bad.Observed.Method = "DELETE"
			case "signature":
				bad.Attestation = "invalid.signature.value"
			case "service":
				target.ID = "other"
			case "expired":
				a.now = func() time.Time { return now.Add(time.Minute) }
				defer func() { a.now = func() time.Time { return now } }()
			}
			result, err := a.AuthenticateAttested(t.Context(), target, bad)
			if err != nil || result.Authenticated || result.AgentID != "" {
				t.Fatalf("tampered request accepted: %+v %v", result, err)
			}
		})
	}
}
