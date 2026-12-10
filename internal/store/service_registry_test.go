package store

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func TestLegacyServicesMigrateOnceAndSurviveWithoutYAML(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { s.Close() }()
	now := time.Now().UTC()
	service := config.ServiceConfig{ID: "registry", DisplayName: "Registry", Enabled: true,
		CallbackOrigin: "https://registry.example",
		ServiceTokens:  []config.Secret{config.Secret(strings.Repeat("s", 32))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Services: []config.ServiceConfig{service}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	// Model the previous release: hashed service credentials exist, but the
	// callback secret has not been saved as durable encrypted material.
	if _, err := s.db.Exec(`DELETE FROM operator_registrations WHERE kind='service'; DELETE FROM registry_imports WHERE kind='service'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	var raw string
	if err := s.db.QueryRow(`SELECT material FROM operator_registrations WHERE kind='service' AND id=?`, service.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []config.Secret{service.ServiceTokens[0], service.ValidationCallbackToken} {
		if strings.Contains(raw, secret.Value()) {
			t.Fatal("migration persisted plaintext credentials")
		}
	}
	material, err := s.ServiceMaterial(ctx, service.ID)
	if err != nil || material.ValidationCallbackToken != service.ValidationCallbackToken || material.CallbackOrigin != service.CallbackOrigin {
		t.Fatalf("migration lost callback material: %v", err)
	}
	if err := s.SetServiceEnabled(ctx, service.ID, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	// An obsolete YAML entry cannot edit the imported material.
	cfg.Services[0].DisplayName = "Obsolete"
	cfg.Services[0].ServiceTokens = []config.Secret{config.Secret(strings.Repeat("o", 32))}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	var after string
	if err := s.db.QueryRow(`SELECT material FROM operator_registrations WHERE kind='service' AND id=?`, service.ID).Scan(&after); err != nil || after != raw {
		t.Fatal("bootstrap rewrote already imported material")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Services = nil
	cfg.Audit.ExcludedEventServices = []string{service.ID}
	cfg.RequestAttestation = &config.RequestAttestationConfig{Signers: []config.RequestSignerConfig{{ID: service.ID, AllowRelay: true}}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	material, err = s.ServiceMaterial(ctx, service.ID)
	if err != nil || material.DisplayName != service.DisplayName || material.ServiceTokens[0] != service.ServiceTokens[0] {
		t.Fatalf("database-only restart lost registration: %v", err)
	}
	if _, err := s.AuthenticateService(ctx, service.ServiceTokens[0].Value()); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("restart undid operator disable: %v", err)
	}
	if err := s.SetServiceEnabled(ctx, service.ID, true, "operator", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateService(ctx, service.ServiceTokens[0].Value()); err != nil {
		t.Fatal(err)
	}
	// Dashboard rotation remains authoritative across another database-only restart.
	material.ServiceTokens = []config.Secret{config.Secret(strings.Repeat("n", 32))}
	material.ValidationCallbackToken = config.Secret(strings.Repeat("d", 32))
	if err := s.SaveService(ctx, material, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateService(ctx, service.ServiceTokens[0].Value()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old token remained active: %v", err)
	}
	if _, err := s.AuthenticateService(ctx, material.ServiceTokens[0].Value()); err != nil {
		t.Fatal(err)
	}
	restored, err := s.ServiceMaterial(ctx, service.ID)
	if err != nil || restored.ValidationCallbackToken != material.ValidationCallbackToken {
		t.Fatalf("callback rotation lost: %v", err)
	}
}

func TestServiceMigrationFailsClosedAndRollsBack(t *testing.T) {
	ctx := t.Context()
	s, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Services: []config.ServiceConfig{{ID: "legacy", DisplayName: "Legacy", Enabled: true, CallbackOrigin: "https://legacy.example", ServiceTokens: []config.Secret{"service-token"}, ValidationCallbackToken: "callback-token"}}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	// Missing import input must not silently disable an unmigrated service.
	// Also drop the stored policy, as on a database from before its import,
	// so the YAML audit exclusions below are imported and checked.
	if _, err := s.db.Exec(`DELETE FROM operator_registrations WHERE kind='service'; DELETE FROM registry_imports WHERE kind='service'; DELETE FROM operator_policy`); err != nil {
		t.Fatal(err)
	}
	original := cfg.Services
	cfg.Services = nil
	if err := s.Bootstrap(ctx, cfg, now); err == nil {
		t.Fatal("missing legacy material accepted")
	}
	if _, err := s.AuthenticateService(ctx, "service-token"); err != nil {
		t.Fatalf("failed migration disabled tokens: %v", err)
	}
	cfg.Services = original
	cfg.Identity.SessionFingerprintKey = ""
	if err := s.Bootstrap(ctx, cfg, now); err == nil {
		t.Fatal("missing encryption key accepted")
	}
	cfg.Identity.SessionFingerprintKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	cfg.Audit.ExcludedEventServices = []string{"typo"}
	if err := s.Bootstrap(ctx, cfg, now); err == nil {
		t.Fatal("unknown durable service reference accepted")
	}
	var count int
	if err := s.db.QueryRow(`SELECT count(*) FROM operator_registrations WHERE kind='service'`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed migration persisted partial material")
	}
	cfg.Audit.ExcludedEventServices = nil
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	cfg.Identity.SessionFingerprintKey = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
	if err := s.Bootstrap(ctx, cfg, now); err == nil {
		t.Fatal("unreadable encrypted material accepted")
	}
	if _, err := s.AuthenticateService(ctx, "service-token"); err != nil {
		t.Fatalf("failed decryption mutated credentials: %v", err)
	}
}
