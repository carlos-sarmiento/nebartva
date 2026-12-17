package nebartvaresource_test

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	nr "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

// A TLS fake authority behind a private CA: ca_file's roots let the default
// transport verify it, without them it is refused, and redirects stay
// unfollowed. This is validation against a local fake, not the deployed
// authority.
func TestCAFileTrustsAPrivateAuthority(t *testing.T) {
	redirect := false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		if redirect {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g","scope":"agent","expires_at":null,"retry":false,"principal":{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":"f"}}`))
	}))
	defer server.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := nr.CheckCAPEM(caPEM); err != nil {
		t.Fatal(err)
	}
	config := func(ca []byte) *nr.Config {
		return &nr.Config{AuthorityURL: server.URL, ServiceID: "example", ServiceToken: nr.NewSecret("synthetic-service-token-000000000000000"), ValidationToken: nr.NewSecret("synthetic-validation-token-0000000000000"), Timeout: 5 * time.Second, CAPEM: ca}
	}
	facts := nr.RequestFacts{Method: http.MethodPost, Target: "/data", Path: "/data", Header: http.Header{"Nebartva-Request": {"synthetic.request.attestation"}}, Body: []byte("{}")}
	if _, err := nr.NewAuthorizer(config(caPEM)).Authorize(context.Background(), facts); err != nil {
		t.Fatalf("with ca_file: %v", err)
	}
	if _, err := nr.NewAuthorizer(config(nil)).Authorize(context.Background(), facts); err == nil {
		t.Fatal("the private CA was trusted without ca_file")
	}
	redirect = true
	if _, err := nr.NewAuthorizer(config(caPEM)).Authorize(context.Background(), facts); err == nil {
		t.Fatal("a redirect was followed")
	}
}
