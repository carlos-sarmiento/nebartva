package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadSample(t *testing.T, replace func(string) string) (*Config, error) {
	t.Helper()
	raw, err := os.ReadFile("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(replace(string(raw))), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

func TestBrowserProfileLoads(t *testing.T) {
	cfg, err := loadSample(t, func(s string) string { return s })
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Browser.Host != "nebartva.example.test" || cfg.Browser.Issuer != "https://id.example.test" || cfg.Browser.Origin() != "https://nebartva.example.test" || len(cfg.Browser.TrustedProxyIPs) != 1 || cfg.Browser.AllowedGroups[0] != "admins" {
		t.Fatalf("browser profile: %#v", cfg.Browser)
	}
}

func TestRetiredForwardedUserOperatorBlockIsRejected(t *testing.T) {
	legacy := "operator:\n  identity_header: X-Forwarded-User\n  trusted_proxy_networks: [127.0.0.1/32]\n  trusted_hosts: [nebartva.example.test]\n  allowed_subjects: [operator@example.test]\n"
	_, err := loadSample(t, func(s string) string { return strings.Replace(s, "browser:", legacy+"browser:", 1) })
	if err == nil || !strings.Contains(err.Error(), "operator was replaced by browser") {
		t.Fatalf("retired operator block accepted: %v", err)
	}
	// Without a browser block, the old block alone still fails closed.
	_, err = loadSample(t, func(s string) string {
		start := strings.Index(s, "browser:")
		end := strings.Index(s, "channels:")
		return s[:start] + legacy + s[end:]
	})
	if err == nil || !strings.Contains(err.Error(), "operator was replaced by browser") || !strings.Contains(err.Error(), "browser allowed_groups") {
		t.Fatalf("legacy-only configuration accepted: %v", err)
	}
	// Readers are not humans: a reader is keyed by its stable id and names
	// only a token. The retired operator subject and the retired list id are
	// unknown fields like any other.
	secret := strings.Repeat("r", 32)
	withReaders := func(block string) func(string) string {
		return func(s string) string { return strings.Replace(s, "channels:", block+"channels:", 1) }
	}
	cfg, err := loadSample(t, withReaders("approval_readers:\n  wallboard:\n    token: "+secret+"\n"))
	if err != nil || len(cfg.ApprovalReaders) != 1 || cfg.ApprovalReaders["wallboard"].Token.Value() != secret {
		t.Fatalf("approval reader keyed by id: %v", err)
	}
	for name, field := range map[string]string{"subject": "subject: unlisted@example.test", "id": "id: wallboard"} {
		_, err = loadSample(t, withReaders("approval_readers:\n  wallboard:\n    "+field+"\n    token: "+secret+"\n"))
		if err == nil || !strings.Contains(err.Error(), "field "+name+" not found") || strings.Contains(err.Error(), "unlisted@example.test") || strings.Contains(err.Error(), secret) {
			t.Fatalf("approval reader %s accepted: %v", name, err)
		}
	}
	// The positional list that a config renderer merged with tokens by index is
	// retired; it fails startup without echoing the credential.
	_, err = loadSample(t, withReaders("approval_readers:\n  - id: wallboard\n    token: "+secret+"\n"))
	if err == nil || !strings.Contains(err.Error(), "approval_readers must be a map keyed by reader id") || strings.Contains(err.Error(), secret) {
		t.Fatalf("approval reader list accepted: %v", err)
	}
	_, err = loadSample(t, withReaders("approval_readers:\n  wallboard:\n    token: "+secret+"\n  wallboard:\n    token: "+strings.Repeat("q", 32)+"\n"))
	if err == nil || !strings.Contains(err.Error(), "listed more than once") || strings.Contains(err.Error(), secret) {
		t.Fatalf("duplicate approval reader accepted: %v", err)
	}
	for name, block := range map[string]string{
		"scalar reader":   "approval_readers:\n  wallboard: " + secret + "\n",
		"scalar readers":  "approval_readers: wallboard\n",
		"duplicate token": "approval_readers:\n  wallboard:\n    token: " + secret + "\n    token: " + secret + "\n",
	} {
		_, err = loadSample(t, withReaders(block))
		if err == nil || !strings.Contains(err.Error(), "approval") || strings.Contains(err.Error(), secret) {
			t.Fatalf("%s accepted or echoed: %v", name, err)
		}
	}
}

func TestBrowserProfileValidationFailsClosed(t *testing.T) {
	valid := BrowserConfig{Host: "nebartva.example.test", Issuer: "https://id.example.test", TrustedProxyIPs: []string{"192.0.2.2"}, AllowedGroups: []string{"admins", "operators"}}
	if problems := valid.validate(); len(problems) != 0 {
		t.Fatalf("valid browser profile rejected: %v", problems)
	}
	withPort := valid
	withPort.Host = "nebartva.example.test:8443"
	if problems := withPort.validate(); len(problems) != 0 {
		t.Fatalf("explicit port rejected: %v", problems)
	}
	for name, mutate := range map[string]func(*BrowserConfig){
		"missing host":        func(b *BrowserConfig) { b.Host = "" },
		"host with scheme":    func(b *BrowserConfig) { b.Host = "https://nebartva.example.test" },
		"host with path":      func(b *BrowserConfig) { b.Host = "nebartva.example.test/operator" },
		"uppercase host":      func(b *BrowserConfig) { b.Host = "Nebartva.Example.Test" },
		"default port":        func(b *BrowserConfig) { b.Host = "nebartva.example.test:443" },
		"missing issuer":      func(b *BrowserConfig) { b.Issuer = "" },
		"http issuer":         func(b *BrowserConfig) { b.Issuer = "http://id.example.test" },
		"issuer credentials":  func(b *BrowserConfig) { b.Issuer = "https://user:pw@id.example.test" },
		"issuer query":        func(b *BrowserConfig) { b.Issuer = "https://id.example.test?x=1" },
		"issuer fragment":     func(b *BrowserConfig) { b.Issuer = "https://id.example.test#x" },
		"issuer whitespace":   func(b *BrowserConfig) { b.Issuer = "https://id.example.test " },
		"no proxies":          func(b *BrowserConfig) { b.TrustedProxyIPs = nil },
		"proxy network":       func(b *BrowserConfig) { b.TrustedProxyIPs = []string{"192.0.2.2/32"} },
		"proxy hostname":      func(b *BrowserConfig) { b.TrustedProxyIPs = []string{"proxy"} },
		"proxy zone":          func(b *BrowserConfig) { b.TrustedProxyIPs = []string{"fe80::1%eth0"} },
		"non-canonical proxy": func(b *BrowserConfig) { b.TrustedProxyIPs = []string{"::ffff:192.0.2.2"} },
		"duplicate proxy":     func(b *BrowserConfig) { b.TrustedProxyIPs = []string{"192.0.2.2", "192.0.2.2"} },
		"missing groups":      func(b *BrowserConfig) { b.AllowedGroups = nil },
		"empty groups":        func(b *BrowserConfig) { b.AllowedGroups = []string{} },
		"empty group name":    func(b *BrowserConfig) { b.AllowedGroups = []string{""} },
		"group grammar":       func(b *BrowserConfig) { b.AllowedGroups = []string{"admins,ops"} },
		"group whitespace":    func(b *BrowserConfig) { b.AllowedGroups = []string{" admins"} },
		"overlong group":      func(b *BrowserConfig) { b.AllowedGroups = []string{strings.Repeat("g", 65)} },
		"duplicate group":     func(b *BrowserConfig) { b.AllowedGroups = []string{"admins", "admins"} },
		"too many groups":     func(b *BrowserConfig) { b.AllowedGroups = manyNames(33) },
		"wildcard group":      func(b *BrowserConfig) { b.AllowedGroups = []string{"*"} },
	} {
		candidate := valid
		candidate.TrustedProxyIPs = append([]string{}, valid.TrustedProxyIPs...)
		candidate.AllowedGroups = append([]string{}, valid.AllowedGroups...)
		mutate(&candidate)
		if problems := candidate.validate(); len(problems) == 0 {
			t.Fatalf("%s accepted: %#v", name, candidate)
		}
	}
}

func manyNames(count int) []string {
	names := make([]string, count)
	for i := range names {
		names[i] = "group-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	return names
}
