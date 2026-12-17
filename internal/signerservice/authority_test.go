package signerservice

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"gopkg.in/yaml.v3"
)

func testConfig() *Config {
	return &Config{Version: requestattestation.SignerProtocolVersion, SocketPath: "/tmp/signer.sock", PrivateKeyFile: "/tmp/key.pem", SignerID: "local", AttestationLifetime: duration.Duration(45 * time.Second), FutureClockSkew: duration.Duration(5 * time.Second), MaximumRequestBytes: 1024 * 1024, MaximumBodyBytes: 1024, AuthorityURL: "https://authority.example", Runtimes: []RuntimeConfig{{ID: "host", AllowedUIDs: []uint32{uint32(os.Getuid())}}}}
}

func useTestAuthority(t *testing.T, s *Service, public ed25519.PublicKey) {
	t.Helper()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), requestattestation.SigningKeysProofScheme) || r.URL.Path != "/v1/signing-keys/agent-a" {
			http.Error(w, "rejected", 401)
			return
		}
		json.NewEncoder(w).Encode(requestattestation.SigningKeys{Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}})
	}))
	t.Cleanup(server.Close)
	s.config.AuthorityURL = server.URL
	s.http.Transport = server.Client().Transport
}

func TestSigningKeyFailuresNeverUseStaleKeys(t *testing.T) {
	s, request := rejectionFixture(t)
	public := ed25519.NewKeyFromSeed(make([]byte, 32)).Public().(ed25519.PublicKey)
	valid := requestattestation.SigningKeys{Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}
	body, _ := json.Marshal(valid)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unavailable", 503, "{}"}, {"unauthorized", 401, "{}"}, {"disabled", 200, `{"enabled":false,"public_keys":[],"runtime_id":""}`},
		{"malformed", 200, "invalid"}, {"unknown fields", 200, `{"enabled":true,"public_keys":[],"extra":true}`},
		{"wrong key", 200, string(body)}, {"bad key", 200, `{"enabled":true,"public_keys":["bad"],"runtime_id":""}`},
		{"oversized", 200, strings.Repeat(" ", 128*1024+1)}, {"redirect", 302, "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/must-not-follow")
				w.WriteHeader(tc.status)
				io.WriteString(w, tc.body)
			}))
			defer server.Close()
			s.config.AuthorityURL = server.URL
			s.http.Transport = server.Client().Transport
			if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
				t.Fatal("lookup failure signed")
			}
		})
	}
	// A previously successful lookup must not make a subsequent outage succeed.
	s, request = rejectionFixture(t)
	if _, err := s.sign(uint32(os.Getuid()), request); err != nil {
		t.Fatal(err)
	}
	s.config.AuthorityURL = "https://127.0.0.1:1"
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("cached keys used during outage")
	}
}

func TestSigningKeysRotationAndIssuerRuntime(t *testing.T) {
	s, request := rejectionFixture(t)
	_, rotated, _ := ed25519.GenerateKey(nil)
	material := requestattestation.SigningKeys{Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(rotated.Public().(ed25519.PublicKey))}}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { json.NewEncoder(w).Encode(material) }))
	defer server.Close()
	s.config.AuthorityURL = server.URL
	s.http.Transport = server.Client().Transport
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("old key accepted after rotation")
	}
	parts := strings.Split(request.Assertion, ".")
	data, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var claims requestattestation.LocalAssertionClaims
	if err := json.Unmarshal(data, &claims); err != nil {
		t.Fatal(err)
	}
	request.Assertion, _ = requestattestation.SignLocalAssertion(rotated, claims)
	if _, err := s.sign(uint32(os.Getuid()), request); err != nil {
		t.Fatal(err)
	}
	claims.AgentID = "issuer.alice"
	request.Assertion, _ = requestattestation.SignLocalAssertion(rotated, claims)
	material.RuntimeID = "host"
	if _, err := s.sign(uint32(os.Getuid()), request); err != nil {
		t.Fatal(err)
	}
	material.RuntimeID = "other-runtime"
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("issuer runtime constraint ignored")
	}
	material.Enabled = false
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("disabled identity signed")
	}
}

func TestSignerConfigRejectsLegacyListsAndInvalidAuthority(t *testing.T) {
	cfg := testConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"http://authority.test", "https://user:password@authority.test", "https://authority.test/path", "https://authority.test?query=1", "https://authority.test/#fragment"} {
		candidate := *cfg
		candidate.AuthorityURL = origin
		if candidate.Validate() == nil {
			t.Fatalf("accepted authority %q", origin)
		}
	}
	for _, field := range []string{"agents: []", "services: []", "runtimes:\n  - id: host\n    allowed_uids: [1]\n    agent_ids: [agent-a]"} {
		data, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, append(data, []byte(field+"\n")...), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Fatalf("legacy policy accepted: %s", field)
		}
	}
}

func TestSignerConfigDurationsAreUnitStrings(t *testing.T) {
	cfg := testConfig()
	cfg.PrivateKeyFile = ""
	cfg.PrivateKeyPEM = "inline"
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "attestation_lifetime: 45s\n") || !strings.Contains(string(data), "future_clock_skew: 5s\n") {
		t.Fatalf("durations not written as unit strings:\n%s", data)
	}
	base := strings.NewReplacer("attestation_lifetime: 45s\n", "", "future_clock_skew: 5s\n", "").Replace(string(data))
	for _, test := range []struct {
		durations string
		valid     bool
	}{
		{"attestation_lifetime: 30s\nfuture_clock_skew: 0s\n", true},
		{"attestation_lifetime: 1m\nfuture_clock_skew: 60s\n", true},
		{"attestation_lifetime_seconds: 45\nfuture_clock_skew_seconds: 5\n", false},
		{"attestation_lifetime: 45\nfuture_clock_skew: 5s\n", false},
		{"attestation_lifetime: 29s\nfuture_clock_skew: 5s\n", false},
		{"attestation_lifetime: 61s\nfuture_clock_skew: 5s\n", false},
		{"attestation_lifetime: 45500ms\nfuture_clock_skew: 5s\n", false},
		{"attestation_lifetime: 45s\nfuture_clock_skew: 61s\n", false},
	} {
		var candidate Config
		decoder := yaml.NewDecoder(strings.NewReader(base + test.durations))
		decoder.KnownFields(true)
		err := decoder.Decode(&candidate)
		if err == nil {
			err = candidate.Validate()
		}
		if (err == nil) != test.valid {
			t.Fatalf("%q: error=%v", test.durations, err)
		}
	}
}

func TestSigningKeyLookupTimeoutAndTLSFailClosed(t *testing.T) {
	s, request := rejectionFixture(t)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	s.config.AuthorityURL = server.URL
	s.http.Timeout = 20 * time.Millisecond
	s.http.Transport = server.Client().Transport
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("timed-out lookup signed")
	}
	s.http.Transport = http.DefaultTransport
	if _, err := s.sign(uint32(os.Getuid()), request); err == nil {
		t.Fatal("untrusted TLS certificate accepted")
	}
}
