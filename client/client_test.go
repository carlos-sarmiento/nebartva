package client

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAttachBindsExactRequestAndRejectsOtherOrigins(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "signer.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	done := make(chan error, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer connection.Close()
		var request map[string]any
		if decodeErr := json.NewDecoder(bufio.NewReader(connection)).Decode(&request); decodeErr != nil {
			done <- decodeErr
			return
		}
		if request["service_id"] != "canary" || request["method"] != "POST" || request["path_query"] != "/v1/read?format=json" || request["body_b64"] != "e30" {
			done <- failure("unexpected_signer_request")
			return
		}
		done <- json.NewEncoder(connection).Encode(map[string]any{
			"version":        "nebartva.signer.v1",
			"attestation":    "a.b.c",
			"correlation_id": "synthetic-correlation",
			"expires_at":     time.Now().Add(time.Hour).Unix(),
		})
	}()

	client := &Client{
		SocketPath: socketPath,
		Assertion:  func() string { return "synthetic.assertion" },
		Timeout:    time.Second,
		ServiceOrigins: map[string]string{
			"canary": "https://canary.example.test",
		},
	}
	request, err := http.NewRequest(http.MethodPost, "https://canary.example.test/v1/read?format=json", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	result, err := client.Attach(t.Context(), request, "canary", []byte(`{}`), "")
	if err != nil || result.Attestation != "a.b.c" || request.Header.Get(HeaderName) != "a.b.c" {
		t.Fatalf("result=%s error=%v header=%q", result, err, request.Header.Get(HeaderName))
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	wrongOrigin, err := http.NewRequest(http.MethodPost, "https://other.example.test/v1/read", nil)
	if err != nil {
		t.Fatal(err)
	}
	wrongOrigin.Header.Set(HeaderName, "caller-controlled")
	if _, err := client.Attach(context.Background(), wrongOrigin, "canary", []byte(`{}`), ""); !IsCategory(err, "request_invalid") {
		t.Fatalf("unexpected error: %v", err)
	}
	if wrongOrigin.Header.Get(HeaderName) != "" {
		t.Fatal("stale attestation header survived a failed attachment")
	}
}

func TestDecodeAuthorizationResponseFailsClosed(t *testing.T) {
	valid := `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":null,"correlation_id":"correlation-1","retry":false}`
	response, err := DecodeAuthorizationResponse(strings.NewReader(valid), 64*1024)
	if err != nil || !response.Allowed || response.GrantID != "grant-1" {
		t.Fatalf("response=%#v error=%v", response, err)
	}
	session := `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"session","expires_at":1787883600,"correlation_id":"correlation-1","retry":false}`
	if response, err := DecodeAuthorizationResponse(strings.NewReader(session), 64*1024); err != nil || response.Scope != "session" || response.CoveredBy != nil {
		t.Fatalf("session response=%#v error=%v", response, err)
	}
	coverage := `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"session","expires_at":1787883600,"correlation_id":"correlation-1","retry":false,"covered_by":"session","standing":false,"overridden":true}`
	if response, err := DecodeAuthorizationResponse(strings.NewReader(coverage), 64*1024); err != nil || response.CoveredBy == nil || *response.CoveredBy != "session" || response.Standing == nil || *response.Standing || response.Overridden == nil || !*response.Overridden {
		t.Fatalf("coverage response=%#v error=%v", response, err)
	}
	coverageDeny := `{"version":"nebartva.request-authorization.v1","allowed":false,"scope":"session","expires_at":null,"reason":"no_matching_grant","correlation_id":"correlation-1","retry":false,"standing":false,"overridden":false}`
	if response, err := DecodeAuthorizationResponse(strings.NewReader(coverageDeny), 64*1024); err != nil || response.Allowed {
		t.Fatalf("coverage deny=%#v error=%v", response, err)
	}
	principal := valid[:len(valid)-1] + `,"principal":{"agent_id":"ilekun.dev-laptop","runtime_id":"ilekun","session_fingerprint":"fingerprint","relay_id":"ilekun"}}`
	if response, err := DecodeAuthorizationResponse(strings.NewReader(principal), 64*1024); err != nil || response.Principal == nil || response.Principal.AgentID != "ilekun.dev-laptop" || response.Principal.RelayID != "ilekun" {
		t.Fatalf("principal response=%#v error=%v", response, err)
	}
	invalid := map[string]string{
		"principal on deny":        `{"version":"nebartva.request-authorization.v1","allowed":false,"expires_at":null,"reason":"no_matching_grant","retry":false,"principal":{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":"f"}}`,
		"principal bad agent":      valid[:len(valid)-1] + `,"principal":{"agent_id":"Agent-a","runtime_id":"agent-runtime","session_fingerprint":"f"}}`,
		"principal no fingerprint": valid[:len(valid)-1] + `,"principal":{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":""}}`,
		"principal unknown field":  valid[:len(valid)-1] + `,"principal":{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":"f","extra":1}}`,
		"coverage scope mismatch":  `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"session","expires_at":1787883600,"correlation_id":"correlation-1","retry":false,"covered_by":"agent","standing":false,"overridden":false}`,
		"coverage standing expiry": `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":1787883600,"correlation_id":"correlation-1","retry":false,"covered_by":"agent","standing":true,"overridden":false}`,
		"coverage partial":         `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":null,"correlation_id":"correlation-1","retry":false,"covered_by":"agent"}`,
		"coverage on deny":         `{"version":"nebartva.request-authorization.v1","allowed":false,"expires_at":null,"reason":"no_matching_grant","correlation_id":"correlation-1","retry":false,"covered_by":"agent","standing":false,"overridden":false}`,
		"coverage invalid covered": `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"agent","expires_at":null,"correlation_id":"correlation-1","retry":false,"covered_by":"global","standing":true,"overridden":false}`,
		"unknown field":            valid[:len(valid)-1] + `,"extra":true}`,
		"allow without grant":      `{"version":"nebartva.request-authorization.v1","allowed":true,"scope":"agent","expires_at":null,"correlation_id":"correlation-1","retry":false}`,
		"allow without scope":      `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","expires_at":null,"correlation_id":"correlation-1","retry":false}`,
		"invalid scope":            `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"grant-1","scope":"invalid","expires_at":null,"correlation_id":"correlation-1","retry":false}`,
		"deny with grant":          `{"version":"nebartva.request-authorization.v1","allowed":false,"grant_id":"grant-1","expires_at":null,"reason":"no_matching_grant","correlation_id":"correlation-1","retry":false}`,
		"deny without reason":      `{"version":"nebartva.request-authorization.v1","allowed":false,"expires_at":null,"correlation_id":"correlation-1","retry":false}`,
	}
	for name, payload := range invalid {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeAuthorizationResponse(strings.NewReader(payload), 64*1024); !IsCategory(err, "authority_response_invalid") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestSessionCapabilityAsksBySession(t *testing.T) {
	encoded, err := json.Marshal(AuthorizationRequest{Version: "nebartva.request-authorization.v1", Capability: SessionCapability("canary.read", json.RawMessage(`{"resource":"status"}`)), ResponseDetail: ResponseDetailCoverage})
	if err != nil || !strings.Contains(string(encoded), `"capability":{"type":"canary.read","payload":{"resource":"status"},"scope":"session"}`) || !strings.Contains(string(encoded), `"response_detail":"coverage"`) {
		t.Fatalf("encoded=%s error=%v", encoded, err)
	}
	plain, err := json.Marshal(AuthorizationRequest{Capability: SessionCapability("canary.read", json.RawMessage(`{}`))})
	if err != nil || strings.Contains(string(plain), "response_detail") {
		t.Fatalf("default request carries response_detail: %s %v", plain, err)
	}
}
