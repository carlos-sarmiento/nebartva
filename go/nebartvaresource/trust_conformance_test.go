package nebartvaresource_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	nr "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

// pemDERs returns the DER bytes of every CERTIFICATE block in a PEM bundle.
func pemDERs(bundle string) [][]byte {
	var ders [][]byte
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return ders
		}
		if block.Type == "CERTIFICATE" {
			ders = append(ders, block.Bytes)
		}
	}
}

// TestTrustStore runs trust-store.json: the pinned roots, and a local TLS
// fake authority issued by the vector's synthetic CA, reached through the
// default transport.
func TestTrustStore(t *testing.T) {
	eachCase(t, "trust-store.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Fingerprint string `json:"fingerprint_sha256"`
			Connect     *struct {
				CAFile      bool `json:"ca_file"`
				SSLCertFile bool `json:"ssl_cert_file"`
			} `json:"connect"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Roots *struct {
				Version      string `json:"version"`
				SHA256       string `json:"sha256"`
				Certificates int    `json:"certificates"`
			} `json:"roots"`
			Trusted *bool `json:"trusted"`
			Status  *struct {
				GrantID string `json:"grant_id"`
				Active  bool   `json:"active"`
			} `json:"status"`
			Error *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		bundle := nr.TrustRootsPEM()
		switch {
		case expect.Roots != nil:
			digest := sha256.Sum256([]byte(bundle))
			if nr.TrustRootsVersion != expect.Roots.Version || hex.EncodeToString(digest[:]) != expect.Roots.SHA256 || len(pemDERs(bundle)) != expect.Roots.Certificates {
				t.Fatalf("roots %s %x %d", nr.TrustRootsVersion, digest, len(pemDERs(bundle)))
			}
			return
		case expect.Trusted != nil:
			found := false
			for _, der := range pemDERs(bundle) {
				digest := sha256.Sum256(der)
				found = found || hex.EncodeToString(digest[:]) == input.Fingerprint
			}
			if found != *expect.Trusted {
				t.Fatalf("trusted = %v", found)
			}
			return
		}
		var testCA, certificate, key, grantID string
		var answer authorityResponse
		unmarshal(t, defaults["test_ca"], &testCA)
		unmarshal(t, defaults["server_certificate"], &certificate)
		unmarshal(t, defaults["server_key"], &key)
		unmarshal(t, defaults["grant_id"], &grantID)
		unmarshal(t, defaults["authority_response"], &answer)
		pair, err := tls.X509KeyPair([]byte(certificate), []byte(key))
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(answer.Status)
			_, _ = w.Write(answer.Body)
		}))
		server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
		server.StartTLS()
		defer server.Close()
		directory := t.TempDir()
		caPath := filepath.Join(directory, "ca.pem")
		if err := os.WriteFile(caPath, []byte(testCA), 0o600); err != nil {
			t.Fatal(err)
		}
		if input.Connect.SSLCertFile {
			t.Setenv("SSL_CERT_FILE", caPath)
			t.Setenv("SSL_CERT_DIR", directory)
		}
		var block map[string]any
		unmarshal(t, defaults["config"], &block)
		block["authority_url"] = server.URL
		if input.Connect.CAFile {
			block["ca_file"] = caPath
		}
		config, err := nr.LoadConfig(block)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		status, err := nr.NewAuthorizer(config).GrantStatus(ctx, grantID)
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if status.GrantID != expect.Status.GrantID || status.Active != expect.Status.Active {
			t.Fatalf("status %+v", status)
		}
	})
}
