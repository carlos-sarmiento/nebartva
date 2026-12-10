package authority

import (
	"encoding/base64"
	"errors"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"strings"
	"testing"
	"time"
)

func TestOperatorRegistrationRejectsApprovalReaderCredentialsBeforePersistence(t *testing.T) {
	for _, role := range []string{"service", "callback"} {
		for _, mode := range []string{"create", "edit", "hydrated-edit"} {
			t.Run(role+"/"+mode, func(t *testing.T) {
				ctx := t.Context()
				db, err := store.Open(ctx, t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				defer db.Close()
				now := time.Now()
				reader := config.Secret(strings.Repeat("r", 32))
				safe := config.ServiceConfig{ID: "fixture", DisplayName: "Safe", Enabled: true, CallbackOrigin: "https://fixture.example", ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}
				cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))}, Services: []config.ServiceConfig{safe}, ApprovalReaders: config.ApprovalReaders{"wallboard": {Token: reader}}}
				if err = db.Bootstrap(ctx, cfg, now); err != nil {
					t.Fatal(err)
				}
				a := New(cfg, db)
				input := RegistrationInput{ID: "fixture", Enabled: true, DisplayName: "Attempted", CallbackOrigin: safe.CallbackOrigin, ServiceTokens: []string{safe.ServiceTokens[0].Value()}, CallbackToken: safe.ValidationCallbackToken.Value()}
				if mode == "create" {
					input.Create = true
					input.ID = "must-not-save"
				}
				if role == "service" {
					input.ServiceTokens = []string{reader.Value()}
				} else {
					input.CallbackToken = reader.Value()
				}
				if mode == "hydrated-edit" {
					historical := safe
					if role == "service" {
						historical.ServiceTokens = []config.Secret{reader}
					} else {
						historical.ValidationCallbackToken = reader
					}
					// Durable readers make that state unreachable: the
					// store refuses a service credential a reader holds.
					if err = db.SaveService(ctx, historical, false, "fixture-operator", now); !errors.Is(err, store.ErrCredentialReused) {
						t.Fatalf("store saved a reader credential as a service credential: %v", err)
					}
					return
				}
				err = a.SaveRegistration(ctx, "service", input, "fixture-operator")
				if err == nil || err.Error() != "reader_credential_role_conflict" || strings.Contains(err.Error(), reader.Value()) {
					t.Fatal("reader credential persisted or error leaked secret")
				}
				if input.Create {
					if _, err = db.Service(ctx, input.ID); err == nil {
						t.Fatal("denied create persisted service")
					}
				} else {
					v, err := db.Service(ctx, input.ID)
					if err != nil || v.DisplayName != "Safe" {
						t.Fatal("denied edit persisted changes")
					}
				}
				if mode != "hydrated-edit" {
					if _, err = db.AuthenticateService(ctx, reader.Value()); err == nil {
						t.Fatal("read credential gained service authority")
					}
				}
			})
		}
	}
}
