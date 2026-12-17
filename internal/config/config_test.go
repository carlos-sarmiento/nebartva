package config

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/duration"
)

func TestLoadRejectsUnknownFieldsWithoutEchoingSecrets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "server:\n  public_bind: test\n  unknown_secret: NEVER_ECHO_ME\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil {
		t.Fatal("unknown field accepted")
	}
	if strings.Contains(err.Error(), "NEVER_ECHO_ME") {
		t.Fatal("configuration error echoed a value")
	}
}

func TestLoadDoesNotRequireProtectedFileMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("unknown: value\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path)
	if err == nil || strings.Contains(err.Error(), "protected") {
		t.Fatalf("unprotected configuration error=%v", err)
	}
}

func TestSecretStringAlwaysRedacts(t *testing.T) {
	if got := Secret("adversarial-secret-value").String(); got != "[REDACTED]" {
		t.Fatalf("secret string=%q", got)
	}
}

func TestLoadRejectsMigrationMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	content := "services:\n  - id: canary\n    mode: legacy\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "field mode not found") {
		t.Fatalf("migration mode error=%v", err)
	}
}

func TestValidateRejectsServiceCredentialSharedAcrossServices(t *testing.T) {
	shared := Secret("shared-service-credential-at-least-32-bytes")
	cfg := Config{Services: []ServiceConfig{
		{ID: "alpha", DisplayName: "Alpha", Enabled: true, ServiceTokens: []Secret{shared}, CallbackOrigin: "https://alpha.example.test", ValidationCallbackToken: "alpha-callback-credential-at-least-32-bytes"},
		{ID: "beta", DisplayName: "Beta", Enabled: true, ServiceTokens: []Secret{shared}, CallbackOrigin: "https://beta.example.test", ValidationCallbackToken: "beta-callback-credential-at-least-32-bytes"},
	}}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "reuses another service credential") {
		t.Fatalf("shared service credential error=%v", err)
	}
}

func TestValidationTimeoutDefaultsAndBounds(t *testing.T) {
	// An omitted key means the default.
	var cfg Config
	if got := cfg.ValidationTimeout(); got != DefaultValidationTimeout {
		t.Fatalf("default validation timeout=%s", got)
	}
	configured := duration.Duration(40 * time.Second)
	cfg.Requests.ValidationTimeout = &configured
	if got := cfg.ValidationTimeout(); got != 40*time.Second {
		t.Fatalf("configured validation timeout=%s", got)
	}
	for _, value := range []time.Duration{0, MinimumValidationTimeout - time.Second, MaximumValidationTimeout + time.Second, 5500 * time.Millisecond} {
		timeout := duration.Duration(value)
		candidate := Config{Requests: RequestConfig{ValidationTimeout: &timeout}}
		err := candidate.Validate()
		if err == nil || !strings.Contains(err.Error(), "validation_timeout") {
			t.Fatalf("validation_timeout=%s error=%v", timeout, err)
		}
	}
	thirty := duration.Duration(30 * time.Second)
	accepted := Config{Requests: RequestConfig{ValidationTimeout: &thirty}}
	if err := accepted.Validate(); err != nil && strings.Contains(err.Error(), "validation_timeout") {
		t.Fatalf("30s rejected: %v", err)
	}
}

func TestRequestLifetimeAcceptsWholeSecondsAndZero(t *testing.T) {
	for _, test := range []struct {
		lifetime time.Duration
		valid    bool
	}{{0, true}, {5 * time.Second, true}, {1500 * time.Millisecond, false}, {106751 * duration.Day, true}} {
		cfg := Config{Requests: RequestConfig{Lifetime: duration.Duration(test.lifetime)}}
		err := cfg.Validate()
		hasLifetimeError := err != nil && strings.Contains(err.Error(), "requests lifetime")
		if hasLifetimeError != !test.valid {
			t.Fatalf("lifetime=%s error=%v", test.lifetime, err)
		}
		if seconds, _ := cfg.Requests.Lifetime.WholeSeconds(); test.valid && cfg.RequestLifetimeSeconds() != seconds {
			t.Fatalf("lifetime seconds=%d want %d", cfg.RequestLifetimeSeconds(), seconds)
		}
	}
}

func TestDurationBoundsAreEnforced(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Config)
		problem string
	}{
		{"token max age must be one hour", func(c *Config) { c.Identity.TokenMaxAge = duration.Duration(3599 * time.Second) }, "identity token_max_age must be 1h"},
		{"identity skew upper bound", func(c *Config) { c.Identity.FutureClockSkew = duration.Duration(5*time.Minute + time.Second) }, "identity future_clock_skew"},
		{"identity skew whole seconds", func(c *Config) { c.Identity.FutureClockSkew = duration.Duration(500 * time.Millisecond) }, "identity future_clock_skew"},
		{"attestation skew upper bound", func(c *Config) {
			c.RequestAttestation = &RequestAttestationConfig{FutureClockSkew: duration.Duration(61 * time.Second)}
		}, "request_attestation future_clock_skew"},
		{"retention must be ninety days", func(c *Config) { c.Audit.AuthorizationRetention = duration.Duration(89 * duration.Day) }, "audit authorization_retention must be 90d"},
	}
	for _, test := range cases {
		cfg := Config{
			Identity: IdentityConfig{TokenMaxAge: duration.Duration(time.Hour), FutureClockSkew: duration.Duration(30 * time.Second)},
			Audit:    AuditConfig{AuthorizationRetention: duration.Duration(90 * duration.Day)},
		}
		if err := cfg.Validate(); err != nil && (strings.Contains(err.Error(), "token_max_age") || strings.Contains(err.Error(), "future_clock_skew") || strings.Contains(err.Error(), "authorization_retention")) {
			t.Fatalf("baseline rejected: %v", err)
		}
		test.mutate(&cfg)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), test.problem) {
			t.Fatalf("%s: error=%v", test.name, err)
		}
	}
	// 2160h is the same 90 days in another unit.
	cfg := Config{Audit: AuditConfig{AuthorizationRetention: duration.Duration(2160 * time.Hour)}}
	if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), "authorization_retention") {
		t.Fatalf("2160h rejected: %v", err)
	}
}

func TestLoadRejectsRetiredAndUnitlessDurations(t *testing.T) {
	for _, content := range []string{
		"identity:\n  token_max_age_seconds: 3600\n",
		"identity:\n  future_clock_skew_seconds: 30\n",
		"request_attestation:\n  future_clock_skew_seconds: 5\n",
		"requests:\n  lifetime_seconds: 86400\n",
		"requests:\n  validation_timeout_seconds: 30\n",
		"audit:\n  authorization_retention_days: 90\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Fatalf("retired key %q error=%v", strings.TrimSpace(content), err)
		}
	}
	for _, content := range []string{
		"identity:\n  token_max_age: 3600\n",
		"identity:\n  token_max_age: 1h30m\n",
		"requests:\n  lifetime: 1.5d\n",
		"requests:\n  validation_timeout: 30S\n",
		"audit:\n  authorization_retention: 90 d\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "duration") {
			t.Fatalf("invalid duration %q error=%v", strings.TrimSpace(content), err)
		}
	}
}

func TestValidateRejectsUnknownOrRepeatedExcludedEventService(t *testing.T) {
	services := []ServiceConfig{{ID: "shared-notes", DisplayName: "Shared Notes", Enabled: true, ServiceTokens: []Secret{"notes-service-credential-at-least-32-bytes"}, CallbackOrigin: "https://notes.example.test", ValidationCallbackToken: "notes-callback-credential-at-least-32-bytes"}}

	// A typo here would otherwise exclude nothing at all, silently.
	unknown := Config{Audit: AuditConfig{ExcludedEventServices: []string{"shared-ntoes"}}, Services: services}
	if err := unknown.ValidateServiceReferences(unknown.Services); err == nil || !strings.Contains(err.Error(), `unknown service "shared-ntoes"`) {
		t.Fatalf("unknown excluded service error=%v", err)
	}

	repeated := Config{Audit: AuditConfig{ExcludedEventServices: []string{"shared-notes", "shared-notes"}}, Services: services}
	if err := repeated.Validate(); err == nil || !strings.Contains(err.Error(), "more than once") {
		t.Fatalf("repeated excluded service error=%v", err)
	}

	empty := Config{Audit: AuditConfig{ExcludedEventServices: []string{""}}, Services: services}
	if err := empty.Validate(); err == nil || !strings.Contains(err.Error(), "must not be empty") {
		t.Fatalf("empty excluded service error=%v", err)
	}

	valid := Config{Audit: AuditConfig{ExcludedEventServices: []string{"shared-notes"}}, Services: services}
	if err := valid.Validate(); err != nil && strings.Contains(err.Error(), "excluded_event_services") {
		t.Fatalf("valid exclusion rejected: %v", err)
	}
	if excluded := valid.ExcludedEventServices(); !excluded["shared-notes"] || len(excluded) != 1 {
		t.Fatalf("excluded set=%#v", excluded)
	}
}

func TestValidateServiceCallbackOrigin(t *testing.T) {
	service := func(origin string) Config {
		return Config{Services: []ServiceConfig{{ID: "axle", DisplayName: "Axle", Enabled: true, ServiceTokens: []Secret{"axle-service-credential-at-least-32-bytes"}, CallbackOrigin: origin, ValidationCallbackToken: "axle-callback-credential-at-least-32-bytes"}}}
	}
	for _, valid := range []string{"https://axle.example.test", "https://axle.example.test:8443", "https://127.0.0.1:9443", "https://[::1]:8443", "https://agents.example.test"} {
		cfg := service(valid)
		if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), "callback_origin") {
			t.Fatalf("valid callback_origin %q rejected: %v", valid, err)
		}
	}
	for _, invalid := range []string{"", "http://axle.example.test", "https://", "https://axle.example.test/", "https://axle.example.test/grants/validate", "https://axle.example.test?x=1", "https://axle.example.test?", "https://axle.example.test#fragment", "https://axle.example.test#", "https://user:secret@axle.example.test", "https://user@axle.example.test", "https://Axle.Example.Test", "HTTPS://axle.example.test", "https://axle.example.test:443", "https://axle.example.test:", "https://axle.example.test:0", "https://axle.example.test:65536", "https://axle.example.test:08443", "https://axle.example.test:https", " https://axle.example.test", "axle.example.test", "//axle.example.test", "https://" + strings.Repeat("a", 512) + ".test"} {
		cfg := service(invalid)
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), `service "axle" callback_origin must be an HTTPS origin`) {
			t.Fatalf("invalid callback_origin %q error=%v", invalid, err)
		}
	}
}

func TestDerivedCallbackURLs(t *testing.T) {
	if got := ValidationCallbackURL("https://viewer.example.test"); got != "https://viewer.example.test/.well-known/nebartva/validate" {
		t.Fatalf("validation URL=%q", got)
	}
	if got := RevocationCallbackURL("https://viewer.example.test:8443"); got != "https://viewer.example.test:8443/.well-known/nebartva/revocations" {
		t.Fatalf("revocation URL=%q", got)
	}
}

func TestCallbackOriginFromLegacyURL(t *testing.T) {
	for legacy, origin := range map[string]string{
		"https://tickets.example.test/nebartva/validate":              "https://tickets.example.test",
		"https://agents.example.test/browser-svc/api/grants/validate": "https://agents.example.test",
		"https://browser-svc.example.test/api/grants/revoked":         "https://browser-svc.example.test",
		"https://nebartva.example.test/v1/management/grants/validate": "https://nebartva.example.test",
		"https://Service.Example:443/validate?x=1#frag":               "https://service.example",
		"https://service.example:8443":                                "https://service.example:8443",
		"https://service.example/":                                    "https://service.example",
	} {
		got, err := CallbackOriginFromURL(legacy)
		if err != nil || got != origin {
			t.Fatalf("CallbackOriginFromURL(%q)=%q,%v want %q", legacy, got, err, origin)
		}
	}
	for _, invalid := range []string{"", "http://service.example/validate", "https://user:pw@service.example/validate", "/validate", "https://"} {
		if got, err := CallbackOriginFromURL(invalid); err == nil {
			t.Fatalf("CallbackOriginFromURL(%q)=%q accepted", invalid, got)
		}
	}
}

func TestUpgradeLegacyCallbacks(t *testing.T) {
	legacy := ServiceConfig{ID: "axle", LegacyValidationURL: "https://axle.example.test/api/nebartva/validate", LegacyRevocationURL: "https://axle.example.test/api/nebartva/revoked"}
	if upgraded, err := legacy.UpgradeLegacyCallbacks(); err != nil || !upgraded || legacy.CallbackOrigin != "https://axle.example.test" || legacy.LegacyValidationURL != "" || legacy.LegacyRevocationURL != "" {
		t.Fatalf("upgraded=%v err=%v material=%#v", upgraded, err, legacy)
	}
	current := ServiceConfig{ID: "viewer", CallbackOrigin: "https://viewer.example.test"}
	if upgraded, err := current.UpgradeLegacyCallbacks(); err != nil || upgraded || current.CallbackOrigin != "https://viewer.example.test" {
		t.Fatalf("current material changed: upgraded=%v err=%v material=%#v", upgraded, err, current)
	}
	broken := ServiceConfig{ID: "broken", LegacyValidationURL: "http://broken.example/validate"}
	if _, err := broken.UpgradeLegacyCallbacks(); err == nil {
		t.Fatal("insecure legacy URL upgraded")
	}
}

func TestLoadRejectsLegacyServiceCallbackURLs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nebartva.yaml")
	if err := os.WriteFile(path, []byte("services:\n- id: legacy\n  validation_url: https://legacy.example/validate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "validation_url") {
		t.Fatalf("legacy validation_url accepted: %v", err)
	}
}

func TestLoadRejectsRetiredExternalURLKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("server:\n  external_url: https://nebartva.example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "external_url") {
		t.Fatalf("retired external_url error=%v", err)
	}
}

func TestValidatePublicOriginIsABareHTTPSOrigin(t *testing.T) {
	const problem = "server public_origin must be an HTTPS origin"
	for _, origin := range []string{"https://nebartva.example.test", "https://nebartva.example.test/", "https://nebartva.example.test:8443"} {
		cfg := Config{Server: ServerConfig{PublicOrigin: origin}}
		if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), problem) {
			t.Fatalf("public_origin %q rejected: %v", origin, err)
		}
	}
	for _, origin := range []string{"", "http://nebartva.example.test", "https://user@nebartva.example.test", "https://nebartva.example.test/prefix", "https://nebartva.example.test/?q=1", "https://nebartva.example.test/#frag"} {
		cfg := Config{Server: ServerConfig{PublicOrigin: origin}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), problem) {
			t.Fatalf("public_origin %q error=%v", origin, err)
		}
	}
}

// public_origin is also what a browser's Origin header is compared to, byte
// for byte (after dropping one trailing "/"). Startup therefore admits exactly
// the spelling a browser emits and refuses every other way of writing the same
// origin, naming the spelling to use, so a deployment can never be valid at
// startup yet refuse its own browser at the MCP endpoint.
func TestValidatePublicOriginIsTheBrowserSerialization(t *testing.T) {
	const problem = "server public_origin must be an HTTPS origin"
	for _, origin := range []string{
		"https://nebartva.example.test",
		"https://nebartva.example.test/",
		"https://nebartva.example.test:8443",
		"https://nebartva.example.test:8443/",
		"https://127.0.0.1:8443",
		"https://[2001:db8::1]",
		"https://[2001:db8::1]:8443/",
		"https://[::ffff:7f00:1]",
		"https://nebartva.example.test.",
		"https://nebartva.example.test.:8443/",
	} {
		cfg := Config{Server: ServerConfig{PublicOrigin: origin}}
		if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), problem) {
			t.Fatalf("public_origin %q rejected: %v", origin, err)
		}
		browser, ok := BrowserOrigin(origin)
		if !ok || cfg.Server.Origin() != browser {
			t.Fatalf("public_origin %q: Origin()=%q browser=%q ok=%v", origin, cfg.Server.Origin(), browser, ok)
		}
	}
	for origin, want := range map[string]string{
		"https://nebartva.example.test:443":    "https://nebartva.example.test",
		"https://nebartva.example.test:443/":   "https://nebartva.example.test",
		"https://Nebartva.Example.TEST":        "https://nebartva.example.test",
		"https://NEBARTVA.example.test:443/":   "https://nebartva.example.test",
		"https://[2001:DB8::1]":                "https://[2001:db8::1]",
		"https://[2001:db8:0:0:0:0:0:1]:8443":  "https://[2001:db8::1]:8443",
		"https://127.1":                        "https://127.0.0.1",
		"https://127.0.1:8443/":                "https://127.0.0.1:8443",
		"https://0x7f.0.0.1":                   "https://127.0.0.1",
		"https://0177.0.0.1":                   "https://127.0.0.1",
		"https://2130706433":                   "https://127.0.0.1",
		"https://127.0.0.0x":                   "https://127.0.0.0",
		"https://nebartva.example.test:08443":  "https://nebartva.example.test:8443",
		"https://nebartva.example.test:00443/": "https://nebartva.example.test",
		"https://nebartva.example.test:":       "https://nebartva.example.test",
		"https://127.0.0.1.":                   "https://127.0.0.1",
		"https://[::ffff:127.0.0.1]":           "https://[::ffff:7f00:1]",
		"https://[::FFFF:7F00:1]":              "https://[::ffff:7f00:1]",
		"https://Nebartva.Example.Test.":       "https://nebartva.example.test.",
	} {
		cfg := Config{Server: ServerConfig{PublicOrigin: origin}}
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), problem) || !strings.Contains(err.Error(), strconv.Quote(want)) {
			t.Fatalf("public_origin %q error=%v, want refusal naming %q", origin, err, want)
		}
	}
	for _, origin := range []string{
		"https://nebartva.example.test..",
		"https://.nebartva.example.test",
		"https://256.0.0.1",
		"https://1.2.3.4.5",
		"https://nebartva.example.test:0",
		"https://nebartva.example.test:65536",
		"https://nebartva.example.test?",
		"https://nebartva.example.test//",
		"https://nébartva.example.test",
		"https://[fe80::1%25eth0]",
		"https://site.0xfffffffffffffffffffff",
		"https://neb<artva.example.test",
		"https://neb>artva.example.test",
	} {
		cfg := Config{Server: ServerConfig{PublicOrigin: origin}}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), problem) {
			t.Fatalf("public_origin %q error=%v", origin, err)
		}
	}
}

// BrowserOrigin's output is pinned to what the WHATWG URL parser (the browser
// algorithm, here Node's URL.origin) returns for the same input, including
// shortened and hex IPv4, IPv4-mapped IPv6, and absolute DNS names.
func TestBrowserOriginMatchesWHATWGSerialization(t *testing.T) {
	for raw, want := range map[string]string{
		"https://127.1":                        "https://127.0.0.1",
		"https://127.0.1:8443/":                "https://127.0.0.1:8443",
		"https://0x7f.0.0.1":                   "https://127.0.0.1",
		"https://0177.0.0.1":                   "https://127.0.0.1",
		"https://2130706433":                   "https://127.0.0.1",
		"https://127.0.0.1.":                   "https://127.0.0.1",
		"https://127.0.0.0x":                   "https://127.0.0.0",
		"https://[::ffff:127.0.0.1]":           "https://[::ffff:7f00:1]",
		"https://[::FFFF:7F00:1]":              "https://[::ffff:7f00:1]",
		"https://[2001:db8:0:0:0:0:0:1]:8443":  "https://[2001:db8::1]:8443",
		"https://[2001:db8:0:0:1:0:0:1]":       "https://[2001:db8::1:0:0:1]",
		"https://Nebartva.Example.Test.":       "https://nebartva.example.test.",
		"https://nebartva.example.test.:8443/": "https://nebartva.example.test.:8443",
		"https://nebartva.example.test:443/":   "https://nebartva.example.test",
		"https://1.65536":                      "https://1.1.0.0",
		"https://nebartva.example.test:08443":  "https://nebartva.example.test:8443",
	} {
		if got, ok := BrowserOrigin(raw); !ok || got != want {
			t.Fatalf("BrowserOrigin(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
	// A final label too large for any integer still ends in a number, so
	// the host is IPv4 and refused rather than read as a DNS name.
	for _, raw := range []string{"https://256.0.0.1", "https://1.2.3.4.5", "https://1.2.3.256", "https://1.16777216",
		"https://site.0xfffffffffffffffffffff", "https://site.0xfffffffffffffffffffff.", "https://site.99999999999999999999999",
		"https://ex.09", "https://ex.09.", "https://1_2.1",
		// WHATWG forbidden domain code points that Go's URL parser accepts.
		"https://neb<artva.example.test", "https://neb>artva.example.test", "https://neb^artva.example.test",
		"https://neb|artva.example.test", "https://neb\x01artva.example.test", "https://neb\x7fartva.example.test"} {
		if got, ok := BrowserOrigin(raw); ok {
			t.Fatalf("BrowserOrigin(%q) = %q; browsers reject this host", raw, got)
		}
	}
}

// An operator upgrading with a zero-padded port, or any other spelling a
// browser rewrites, is told the exact value to put in the configuration.
func TestValidatePublicOriginNamesTheFixForAnUpgrade(t *testing.T) {
	cfg := Config{Server: ServerConfig{PublicOrigin: "https://nebartva.example.test:08443/"}}
	err := cfg.Validate()
	const want = `server public_origin must be an HTTPS origin written as a browser sends it in Origin: use "https://nebartva.example.test:8443"`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("error=%v, want it to contain %s", err, want)
	}
	cfg = Config{Server: ServerConfig{PublicOrigin: "https://nebartva.example.test/prefix"}}
	err = cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), `for example "https://nebartva.example.test" or "https://nebartva.example.test:8443"`) {
		t.Fatalf("malformed origin error carries no example: %v", err)
	}
}
