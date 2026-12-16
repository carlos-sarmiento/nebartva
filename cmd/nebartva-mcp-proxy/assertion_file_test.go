package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

// TestAssertionSourceAcceptsExactlyOne checks NAME and NAME_FILE: one is
// required, both is refused, and an unreadable or group-readable file fails
// at startup.
func TestAssertionSourceAcceptsExactlyOne(t *testing.T) {
	const name = "NEBARTVA_TEST_ASSERTION"
	directory := t.TempDir()
	good := filepath.Join(directory, "good")
	loose := filepath.Join(directory, "loose")
	if err := os.WriteFile(good, []byte("a.b.c\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(loose, []byte("a.b.c\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		value, file string
		ok          bool
		wantFile    bool
	}{
		{"a.b.c", "", true, false},
		{"", good, true, true},
		{"a.b.c", good, false, false},
		{"", "", false, false},
		{"", loose, false, false},
		{"", filepath.Join(directory, "missing"), false, false},
	}
	for _, item := range cases {
		t.Setenv(name, item.value)
		t.Setenv(name+assertionFileSuffix, item.file)
		value, path, err := assertionSource(name)
		if (err == nil) != item.ok || (path != "") != item.wantFile || (item.ok && !item.wantFile && value != item.value) {
			t.Fatalf("value=%q file=%q: got value=%q path=%q err=%v", item.value, item.file, value, path, err)
		}
	}
}

// TestProxyRereadsApprovalFileForEveryRequest rotates the approval file
// between two calls and expects the new proof on the second.
func TestProxyRereadsApprovalFileForEveryRequest(t *testing.T) {
	var proofs []string
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		proofs = append(proofs, request.Header.Get(requestattestation.ApprovalProofHeader))
		response.Header().Set("Content-Type", "application/json")
		_, _ = response.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer server.Close()
	directory := t.TempDir()
	tokenPath := filepath.Join(directory, "session-token")
	approvalPath := filepath.Join(directory, "approval")
	write := func(path, value string) {
		t.Helper()
		temporary := path + ".tmp"
		if err := os.WriteFile(temporary, []byte(value+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(temporary, path); err != nil {
			t.Fatal(err)
		}
	}
	write(tokenPath, "token")
	write(approvalPath, "proof-one")
	p := &proxy{config: proxyConfig{UpstreamURL: server.URL, UpstreamKind: "authority", IdentityMode: "legacy-v1", TimeoutSeconds: 5, MaximumResponseBytes: 64 * 1024}, tokenFile: tokenPath, approvalFile: approvalPath, http: &http.Client{Timeout: 5 * time.Second}}
	message := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	p.forward(t.Context(), message)
	write(approvalPath, "proof-two")
	p.forward(t.Context(), message)
	if len(proofs) != 2 || proofs[0] != "proof-one" || proofs[1] != "proof-two" {
		t.Fatalf("approval proofs %q", proofs)
	}
	if err := os.Remove(approvalPath); err != nil {
		t.Fatal(err)
	}
	if got := string(p.forward(t.Context(), message)); got != `{"error":{"code":-32000,"message":"approval_assertion_invalid"},"id":1,"jsonrpc":"2.0"}` {
		t.Fatalf("missing approval file: %s", got)
	}
	_ = nebartvaclient.AssertionEnv
}
