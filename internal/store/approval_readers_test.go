package store

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func readerFixtureConfig(readers config.ApprovalReaders) *config.Config {
	return &config.Config{
		Identity:        config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))},
		Services:        []config.ServiceConfig{{ID: "fixture", DisplayName: "Fixture", Enabled: true, CallbackOrigin: "https://fixture.example", ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}},
		ApprovalReaders: readers,
	}
}

func reopen(t *testing.T, dir string, cfg *config.Config, now time.Time) *Store {
	t.Helper()
	db, err := Open(t.Context(), dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Bootstrap(t.Context(), cfg, now); err != nil {
		db.Close()
		t.Fatal(err)
	}
	return db
}

func readerAudit(t *testing.T, db *Store, id string) []string {
	t.Helper()
	rows, err := db.db.QueryContext(t.Context(), `SELECT event_type FROM audit_events WHERE object_type='approval_reader' AND object_id=? ORDER BY rowid`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var events []string
	for rows.Next() {
		var event string
		if err := rows.Scan(&event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	return events
}

func TestApprovalReadersImportOnceThenStaleYAMLIsIgnored(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	now := time.Now()
	original := strings.Repeat("r", 32)
	db := reopen(t, dir, readerFixtureConfig(config.ApprovalReaders{"wallboard": {Token: config.Secret(original)}}), now)
	if id, err := db.AuthenticateApprovalReader(ctx, original); err != nil || id != "wallboard" {
		t.Fatalf("imported reader did not authenticate: %q %v", id, err)
	}
	if got := readerAudit(t, db, "wallboard"); len(got) != 1 || got[0] != "approval_reader.imported" {
		t.Fatalf("import audit: %v", got)
	}
	// The operator rotates the credential and removes the reader; a restart
	// with the old YAML must restore neither.
	rotated := strings.Repeat("n", 40)
	if err := db.RotateApprovalReader(ctx, "wallboard", rotated, "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db = reopen(t, dir, readerFixtureConfig(config.ApprovalReaders{"wallboard": {Token: config.Secret(original)}, "late": {Token: config.Secret(strings.Repeat("l", 32))}}), now)
	if _, err := db.AuthenticateApprovalReader(ctx, original); !errors.Is(err, ErrNotFound) {
		t.Fatal("stale YAML restored a rotated credential")
	}
	if id, err := db.AuthenticateApprovalReader(ctx, rotated); err != nil || id != "wallboard" {
		t.Fatal("rotated credential lost across restart")
	}
	if _, err := db.AuthenticateApprovalReader(ctx, strings.Repeat("l", 32)); !errors.Is(err, ErrNotFound) {
		t.Fatal("YAML reader imported after the registry became operator-owned")
	}
	if err := db.DeleteApprovalReader(ctx, "wallboard", "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db = reopen(t, dir, readerFixtureConfig(config.ApprovalReaders{"wallboard": {Token: config.Secret(original)}}), now)
	defer db.Close()
	if readers, err := db.ApprovalReaders(ctx); err != nil || len(readers) != 0 {
		t.Fatalf("stale YAML recreated a deleted reader: %v %v", readers, err)
	}
}

func TestApprovalReadersEmptyYAMLDoesNotClaimTheRegistry(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	db := reopen(t, dir, readerFixtureConfig(nil), now)
	db.Close()
	token := strings.Repeat("r", 32)
	db = reopen(t, dir, readerFixtureConfig(config.ApprovalReaders{"wallboard": {Token: config.Secret(token)}}), now)
	defer db.Close()
	if id, err := db.AuthenticateApprovalReader(t.Context(), token); err != nil || id != "wallboard" {
		t.Fatal("first YAML reader was not imported after an empty start")
	}
}

func TestApprovalReaderLifecycle(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	db := reopen(t, t.TempDir(), readerFixtureConfig(nil), now)
	defer db.Close()
	first, second := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := db.CreateApprovalReader(ctx, "wallboard", "", first, "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateApprovalReader(ctx, "wallboard", "", second, "fixture-human", now); !errors.Is(err, ErrApprovalReaderExists) {
		t.Fatalf("duplicate reader: %v", err)
	}
	if err := db.CreateApprovalReader(ctx, "other", "", first, "fixture-human", now); !errors.Is(err, ErrCredentialReused) {
		t.Fatalf("shared reader credential: %v", err)
	}
	later := now.Add(time.Hour)
	if err := db.RotateApprovalReader(ctx, "wallboard", second, "fixture-human", later); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthenticateApprovalReader(ctx, first); !errors.Is(err, ErrNotFound) {
		t.Fatal("old credential still works after rotation")
	}
	readers, err := db.ApprovalReaders(ctx)
	if err != nil || len(readers) != 1 || !readers[0].Enabled || readers[0].TokenRotatedAt.Unix() != later.Unix() || readers[0].CreatedAt.Unix() != now.Unix() {
		t.Fatalf("reader view: %+v %v", readers, err)
	}
	if err := db.SetApprovalReaderEnabled(ctx, "wallboard", false, "fixture-human", later); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AuthenticateApprovalReader(ctx, second); !errors.Is(err, ErrNotFound) {
		t.Fatal("disabled reader authenticated")
	}
	if err := db.SetApprovalReaderEnabled(ctx, "wallboard", true, "fixture-human", later); err != nil {
		t.Fatal(err)
	}
	if id, err := db.AuthenticateApprovalReader(ctx, second); err != nil || id != "wallboard" {
		t.Fatal("re-enabled reader did not authenticate")
	}
	for _, err := range []error{
		db.RotateApprovalReader(ctx, "nobody", strings.Repeat("z", 64), "fixture-human", now),
		db.SetApprovalReaderEnabled(ctx, "nobody", true, "fixture-human", now),
		db.DeleteApprovalReader(ctx, "nobody", "fixture-human", now),
	} {
		if !errors.Is(err, ErrNotFound) {
			t.Fatalf("missing reader: %v", err)
		}
	}
	if err := db.DeleteApprovalReader(ctx, "wallboard", "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	want := []string{"approval_reader.created", "approval_reader.credential_rotated", "approval_reader.disabled", "approval_reader.enabled", "approval_reader.deleted"}
	if got := readerAudit(t, db, "wallboard"); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("audit trail: %v", got)
	}
	var leaked bool
	if err := db.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE metadata LIKE ? OR metadata LIKE ?)`, "%"+first+"%", "%"+second+"%").Scan(&leaked); err != nil || leaked {
		t.Fatal("audit recorded a reader credential")
	}
}

func TestApprovalReaderAndServiceCredentialsStaySeparate(t *testing.T) {
	ctx := t.Context()
	now := time.Now()
	cfg := readerFixtureConfig(nil)
	db := reopen(t, t.TempDir(), cfg, now)
	defer db.Close()
	service := cfg.Services[0]
	for _, token := range []config.Secret{service.ServiceTokens[0], service.ValidationCallbackToken} {
		if err := db.CreateApprovalReader(ctx, "wallboard", "", token.Value(), "fixture-human", now); !errors.Is(err, ErrCredentialReused) {
			t.Fatalf("reader took a service credential: %v", err)
		}
	}
	reader := strings.Repeat("r", 64)
	if err := db.CreateApprovalReader(ctx, "wallboard", "", reader, "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	// The YAML map is empty, so only the durable registry can catch this.
	for _, role := range []string{"service", "callback"} {
		edited := service
		if role == "service" {
			edited.ServiceTokens = []config.Secret{config.Secret(reader)}
		} else {
			edited.ValidationCallbackToken = config.Secret(reader)
		}
		if err := db.SaveService(ctx, edited, false, "fixture-human", now); !errors.Is(err, ErrCredentialReused) {
			t.Fatalf("%s took a reader credential: %v", role, err)
		}
	}
	if _, err := db.AuthenticateService(ctx, reader); err == nil {
		t.Fatal("reader credential gained service authority")
	}
}

func TestApprovalReaderDescriptionIsDisplayOnlyAndMigratesInPlace(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	now := time.Now()
	db := reopen(t, dir, readerFixtureConfig(nil), now)
	// Recreate the table as the first reader-management release left it,
	// without the description column, holding one reader.
	if _, err := db.db.ExecContext(ctx, `DROP TABLE approval_readers; CREATE TABLE approval_readers (id TEXT PRIMARY KEY, token_hash TEXT NOT NULL UNIQUE, enabled INTEGER NOT NULL CHECK (enabled IN (0,1)), created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, token_rotated_at INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	token := strings.Repeat("t", 64)
	if _, err := db.db.ExecContext(ctx, `INSERT INTO approval_readers(id,token_hash,enabled,created_at,updated_at,token_rotated_at) VALUES('wallboard',?,1,1,1,1)`, tokenHash(token)); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db = reopen(t, dir, readerFixtureConfig(nil), now)
	defer db.Close()
	readers, err := db.ApprovalReaders(ctx)
	if err != nil || len(readers) != 1 || readers[0].Description != "" {
		t.Fatalf("migrated reader: %+v %v", readers, err)
	}
	if err := db.SetApprovalReaderDescription(ctx, "wallboard", "Status dashboard in the office", "fixture-human", now); err != nil {
		t.Fatal(err)
	}
	if id, err := db.AuthenticateApprovalReader(ctx, token); err != nil || id != "wallboard" {
		t.Fatal("description change affected access")
	}
	if readers, _ := db.ApprovalReaders(ctx); readers[0].Description != "Status dashboard in the office" {
		t.Fatalf("description not stored: %+v", readers)
	}
	if err := db.SetApprovalReaderDescription(ctx, "nobody", "x", "fixture-human", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing reader: %v", err)
	}
	if got := readerAudit(t, db, "wallboard"); len(got) != 1 || got[0] != "approval_reader.description_changed" {
		t.Fatalf("audit: %v", got)
	}
}
