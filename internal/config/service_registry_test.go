package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadDefersServiceReferencesToDatabaseBootstrap(t *testing.T) {
	cfg, err := Load("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	agents := cfg.Agents
	cfg.Agents = nil
	services := cfg.Services
	cfg.Services = nil
	cfg.Audit.ExcludedEventServices = []string{"canary"}
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("database-only service configuration rejected: %v", err)
	}
	if err := loaded.ValidateServiceReferences(nil); err == nil {
		t.Fatal("bootstrap reference validation accepted an empty registry")
	}
	if err := loaded.ValidateAgentReferences(agents); err != nil {
		t.Fatal(err)
	}
	if err := loaded.ValidateServiceReferences(services); err != nil {
		t.Fatal(err)
	}
}

func TestAuthoritySignerRejectsRemovedServiceAllowlist(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Replace(string(raw), "      allowed_runtimes:", "      allowed_services: [canary]\n      allowed_runtimes:", 1)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "field allowed_services not found") {
		t.Fatalf("removed signer field accepted: %v", err)
	}
}

func TestRejectsRemovedRelaysSection(t *testing.T) {
	raw, err := os.ReadFile("../../contracts/v1/nebartva-config.yaml")
	if err != nil {
		t.Fatal(err)
	}
	content := strings.Replace(string(raw), "request_attestation:", "request_attestation:\n  relays: []", 1)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "field relays not found") {
		t.Fatalf("removed relays accepted: %v", err)
	}
}
