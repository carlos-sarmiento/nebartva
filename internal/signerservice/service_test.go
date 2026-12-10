package signerservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func TestSignerChecksPeerAndBindsArbitraryServiceMethodAndPath(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(nil)
	_, signerPrivate, _ := ed25519.GenerateKey(nil)
	cfg := testConfig()
	service := New(cfg, signerPrivate, requestattestation.KeyID(signerPrivate.Public().(ed25519.PublicKey)))
	useTestAuthority(t, service, agentPublic)
	service.now = func() time.Time { return now }
	assertion, _ := requestattestation.SignLocalAssertion(agentPrivate, requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "fossil", SessionID: "session", RuntimeID: "host", IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.LocalAudience})
	request := requestattestation.SignerRequest{Version: requestattestation.SignerProtocolVersion, Assertion: assertion, ServiceID: "canary", Method: "POST", PathQuery: "/v1/read", Headers: map[string]string{"content-type": "application/json"}, BodyBase64: base64.RawURLEncoding.EncodeToString([]byte(`{}`))}
	response, err := service.sign(uint32(os.Getuid()), request)
	if err != nil || response.CorrelationID == "" || response.Attestation == "" {
		t.Fatalf("response=%#v error=%v", response, err)
	}
	for _, mutate := range []func(*requestattestation.SignerRequest){
		func(value *requestattestation.SignerRequest) { value.PathQuery = "https://evil.test/v1/read" },
		func(value *requestattestation.SignerRequest) { value.Headers["authorization"] = "secret" },
		func(value *requestattestation.SignerRequest) { value.Headers["idempotency-key"] = "operation-1" },
	} {
		candidate := request
		candidate.Headers = map[string]string{"content-type": "application/json"}
		mutate(&candidate)
		if _, err := service.sign(uint32(os.Getuid()), candidate); err == nil {
			t.Fatal("unauthorized signer request accepted")
		}
	}
	if _, err := service.sign(uint32(os.Getuid()+1), request); err == nil {
		t.Fatal("wrong peer uid accepted")
	}
	oversized := request
	oversized.BodyBase64 = base64.RawURLEncoding.EncodeToString(make([]byte, 1025))
	if _, err := service.sign(uint32(os.Getuid()), oversized); err == nil {
		t.Fatal("oversized body accepted")
	}
}

func TestLoadConfiguredPrivateKeyAcceptsInlinePKCS8(t *testing.T) {
	_, privateKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	pemValue := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	loaded, keyID, err := LoadConfiguredPrivateKey(&Config{PrivateKeyPEM: Secret(pemValue)})
	if err != nil || !bytes.Equal(loaded, privateKey) || keyID != requestattestation.KeyID(privateKey.Public().(ed25519.PublicKey)) {
		t.Fatalf("keyID=%q err=%v", keyID, err)
	}
	if Secret(pemValue).String() != "[REDACTED]" {
		t.Fatal("inline private key stringified")
	}
}

func TestSignerKeyRequiresProtectedRegularSingleLinkFile(t *testing.T) {
	_, privateKey, _ := ed25519.GenerateKey(nil)
	encoded, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: encoded})
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, keyID, err := LoadPrivateKey(path)
	if err != nil || !loaded.Equal(privateKey) || keyID == "" {
		t.Fatalf("key rejected: %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("group-readable key accepted")
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(filepath.Dir(path), "link.pem")
	if err := os.Symlink(path, symlink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPrivateKey(symlink); err == nil {
		t.Fatal("symlink key accepted")
	}
	hardlink := filepath.Join(filepath.Dir(path), "hard.pem")
	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadPrivateKey(path); err == nil {
		t.Fatal("multi-link key accepted")
	}
}

// A local assertion may carry the session's approval channel. The signer
// accepts it, nests it unchanged, and still rejects any other unknown claim
// or an invalid channel.
func TestSignerAcceptsLocalAssertionApprovalChannel(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	agentPublic, agentPrivate, _ := ed25519.GenerateKey(nil)
	_, signerPrivate, _ := ed25519.GenerateKey(nil)
	cfg := testConfig()
	service := New(cfg, signerPrivate, requestattestation.KeyID(signerPrivate.Public().(ed25519.PublicKey)))
	useTestAuthority(t, service, agentPublic)
	service.now = func() time.Time { return now }
	claims := requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "fossil", SessionID: "session", RuntimeID: "host", IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.LocalAudience, ApprovalChannel: &domain.Channel{Adapter: "ikat", Target: "room"}}
	assertion, err := requestattestation.SignLocalAssertion(agentPrivate, claims)
	if err != nil {
		t.Fatal(err)
	}
	request := requestattestation.SignerRequest{Version: requestattestation.SignerProtocolVersion, Assertion: assertion, ServiceID: "nebartva", Method: "POST", PathQuery: "/mcp", Headers: map[string]string{"content-type": "application/json"}, BodyBase64: base64.RawURLEncoding.EncodeToString([]byte(`{}`))}
	response, err := service.sign(uint32(os.Getuid()), request)
	if err != nil || response.Attestation == "" {
		t.Fatalf("assertion with approval channel rejected: %v", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(response.Attestation, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var attestation requestattestation.AttestationClaims
	if err := json.Unmarshal(payload, &attestation); err != nil || attestation.Assertion != assertion || attestation.ServiceID != requestattestation.AuthorityServiceID {
		t.Fatalf("attestation=%#v err=%v", attestation, err)
	}

	// Signed with valid structure but an unknown extra claim, or a channel
	// the authority would never route to.
	sign := func(value any) string {
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","kid":"` + requestattestation.KeyID(agentPublic) + `","typ":"` + requestattestation.LocalAssertionType + `"}`))
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		input := header + "." + base64.RawURLEncoding.EncodeToString(encoded)
		return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(agentPrivate, []byte(input)))
	}
	extra := struct {
		requestattestation.LocalAssertionClaims
		Extra string `json:"extra"`
	}{claims, "x"}
	invalidChannel := claims
	invalidChannel.ApprovalChannel = &domain.Channel{Adapter: "operator", Target: "chat"}
	for name, candidate := range map[string]string{"unknown field": sign(extra), "invalid channel": sign(invalidChannel), "control": sign(claims)} {
		rejected := request
		rejected.Assertion = candidate
		_, err := service.sign(uint32(os.Getuid()), rejected)
		if (err == nil) != (name == "control") {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}
