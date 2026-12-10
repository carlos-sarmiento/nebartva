package nebartvaresource

import (
	"crypto/x509"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// The default transport trusts exactly the embedded roots plus ca_file,
// never the platform store. Go caches the platform store per process, so the
// shared system-store vector alone cannot catch a regression here.
func TestTrustTransportUsesOnlyThePinnedRoots(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "conformance", "resource", "trust-store.json"))
	if err != nil {
		t.Skip("conformance vectors live in the Nebartva repository, not the module zip")
	}
	var vectors struct {
		Defaults struct {
			TestCA string `json:"test_ca"`
		} `json:"defaults"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	for _, extra := range [][]byte{nil, []byte(vectors.Defaults.TestCA)} {
		want := x509.NewCertPool()
		want.AppendCertsFromPEM([]byte(trustRootsPEM))
		want.AppendCertsFromPEM(extra)
		transport := trustTransport(extra).(*http.Transport)
		if !transport.TLSClientConfig.RootCAs.Equal(want) {
			t.Fatalf("with %d extra bytes the transport's roots differ from the pinned bundle", len(extra))
		}
	}
	system, err := x509.SystemCertPool()
	if err == nil && system.Equal(trustTransport(nil).(*http.Transport).TLSClientConfig.RootCAs) {
		t.Fatal("the transport's roots are the platform store")
	}
}
