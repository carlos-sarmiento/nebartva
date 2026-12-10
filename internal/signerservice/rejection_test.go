package signerservice

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func rejectionFixture(t *testing.T) (*Service, requestattestation.SignerRequest) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_788_100_000, 0).UTC()
	cfg := testConfig()
	service := New(cfg, signer, requestattestation.KeyID(signer.Public().(ed25519.PublicKey)))
	useTestAuthority(t, service, public)
	service.now = func() time.Time { return now }
	assertion, err := requestattestation.SignLocalAssertion(private, requestattestation.LocalAssertionClaims{
		Version: requestattestation.LocalAssertionVersion, AgentID: "fossil", SessionID: "session", RuntimeID: "host",
		IssuedAt: now.Add(-time.Second).Unix(), ExpiresAt: now.Add(time.Minute).Unix(), Audience: requestattestation.LocalAudience,
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, requestattestation.SignerRequest{
		Version: requestattestation.SignerProtocolVersion, Assertion: assertion, ServiceID: "router-mcp", Method: "POST", PathQuery: "/mcp",
		Headers: map[string]string{"content-type": "application/json"}, BodyBase64: base64.RawURLEncoding.EncodeToString([]byte("{}")),
	}
}

func TestSignerAcceptsServiceIDsWithoutLocalRegistration(t *testing.T) {
	service, request := rejectionFixture(t)
	for _, id := range []string{"router-mcp", "new-service", "nebartva"} {
		request.ServiceID = id
		request.Method = "DELETE"
		request.PathQuery = "/api/new-route?exact=1"
		response, err := service.sign(uint32(os.Getuid()), request)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(response.Attestation, ".")
		signature, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || !ed25519.Verify(service.privateKey.Public().(ed25519.PublicKey), []byte(parts[0]+"."+parts[1]), signature) {
			t.Fatal("invalid attestation signature")
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		var claims requestattestation.AttestationClaims
		if err != nil || json.Unmarshal(payload, &claims) != nil {
			t.Fatal("invalid claims")
		}
		if claims.ServiceID != id || claims.Assertion != request.Assertion || claims.Request.Method != request.Method || claims.Request.PathQuery != request.PathQuery || claims.Request.BodySHA256 != requestattestation.BodyDigest([]byte("{}")) || claims.Request.Headers["content-type"] != "application/json" {
			t.Fatalf("request binding changed: %+v", claims)
		}
	}
	if _, err := service.sign(uint32(os.Getuid()+1), request); err == nil {
		t.Fatal("untrusted peer accepted")
	}
}

func signerSocketReply(t *testing.T, service *Service, request requestattestation.SignerRequest) map[string]any {
	t.Helper()
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(t.TempDir(), "signer.sock"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptUnix()
		if err == nil {
			service.handle(conn)
		}
		done <- err
	}()
	conn, err := net.DialUnix("unix", nil, listener.Addr().(*net.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		t.Fatal(err)
	}
	var reply map[string]any
	if err := json.NewDecoder(conn).Decode(&reply); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	return reply
}

func TestSignerSocketRejectionsRemainMinimalAndFailClosed(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Service, *requestattestation.SignerRequest)
		code   string
	}{
		{"invalid assertion", func(_ *Service, r *requestattestation.SignerRequest) { r.Assertion = "invalid-assertion" }, "request_rejected"},
		{"runtime UID denied", func(s *Service, _ *requestattestation.SignerRequest) { s.runtimes["host"] = runtimeRegistration{} }, "request_rejected"},
		{"unknown runtime", func(s *Service, _ *requestattestation.SignerRequest) { delete(s.runtimes, "host") }, "request_rejected"},
		{"malformed body", func(_ *Service, r *requestattestation.SignerRequest) { r.BodyBase64 = "!" }, "request_rejected"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			service, request := rejectionFixture(t)
			tc.change(service, &request)
			reply := signerSocketReply(t, service, request)
			// No assertion, body, service details or raw verifier error may be reflected.
			if len(reply) != 2 || reply["version"] != requestattestation.SignerProtocolVersion || reply["error"] != tc.code {
				t.Fatal("unexpected rejection response shape or category")
			}
		})
	}
	t.Run("registered service still signs", func(t *testing.T) {
		service, request := rejectionFixture(t)
		request.ServiceID = "canary"
		reply := signerSocketReply(t, service, request)
		if reply["error"] != nil || reply["attestation"] == nil || reply["correlation_id"] == nil {
			t.Fatal("configured service failed to sign")
		}
	})
}
