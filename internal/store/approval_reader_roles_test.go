package store

import (
	"encoding/base64"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"strings"
	"testing"
	"time"
)

func TestBootstrapRejectsDurableApprovalReaderCredentialCollisionsBeforeWrites(t *testing.T) {
	for _, role := range []string{"service", "callback"} {
		t.Run(role, func(t *testing.T) {
			ctx := t.Context()
			dir := t.TempDir()
			now := time.Now()
			db, err := Open(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			reader := config.Secret(strings.Repeat("r", 32))
			safe := config.ServiceConfig{ID: "fixture", DisplayName: "YAML", Enabled: true, CallbackOrigin: "https://fixture.example", ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}
			cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))}, Services: []config.ServiceConfig{safe}}
			if err = db.Bootstrap(ctx, cfg, now); err != nil {
				t.Fatal(err)
			}
			saved := safe
			saved.DisplayName = "Durable"
			if role == "service" {
				saved.ServiceTokens = []config.Secret{reader}
			} else {
				saved.ValidationCallbackToken = reader
			}
			if err = db.SaveService(ctx, saved, false, "fixture-operator", now); err != nil {
				t.Fatal(err)
			}
			if err = db.Close(); err != nil {
				t.Fatal(err)
			}
			db, err = Open(ctx, dir)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			cfg.ApprovalReaders = config.ApprovalReaders{"wallboard": {Token: reader}}
			extra := safe
			extra.ID = "must-not-commit"
			extra.ServiceTokens = []config.Secret{config.Secret(strings.Repeat("e", 32))}
			cfg.Services = append(cfg.Services, extra)
			err = db.Bootstrap(ctx, cfg, now)
			if err == nil || strings.Contains(err.Error(), reader.Value()) {
				t.Fatal("durable collision accepted or secret leaked")
			}
			if _, err = db.Service(ctx, extra.ID); err == nil {
				t.Fatal("failed startup committed new service")
			}
			existing, err := db.Service(ctx, safe.ID)
			if err != nil || existing.DisplayName != "Durable" {
				t.Fatal("failed startup changed saved service")
			}
		})
	}
}
