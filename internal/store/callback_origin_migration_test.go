package store

import (
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

// legacyServiceMaterial is the JSON shape service registration material had
// before schema 11: Go field names, with full callback URLs.
type legacyServiceMaterial struct {
	ID                      string
	DisplayName             string
	Enabled                 bool
	ServiceTokens           []config.Secret
	ValidationURL           string
	ValidationCallbackToken config.Secret
	RevocationURL           string
}

type legacyRegistration struct {
	id, validationURL, revocationURL, origin string
}

// registryShapedRegistrations is a synthetic registry with the shape the
// schema 11 migration must handle: 37 registrations, two sharing one origin
// (tickets and its runner), one callback under a path on a shared host, the
// management service, and two services with revocation URLs.
var registryShapedRegistrations = []legacyRegistration{
	{"beech", "https://beech.example.test/api/nebartva/validate", "https://beech.example.test/api/nebartva/revoked", "https://beech.example.test"},
	{"chestnut", "https://chestnut.example.test/api/grants/validate", "https://chestnut.example.test/api/grants/revoked", "https://chestnut.example.test"},
	{"chestnut-shared", "https://shared.example.test/chestnut/api/grants/validate", "", "https://shared.example.test"},
	{"tickets", "https://tickets.example.test/nebartva/validate", "", "https://tickets.example.test"},
	{"tickets-runner", "https://tickets.example.test/nebartva/validate", "", "https://tickets.example.test"},
	{domain.ManagementServiceID, "https://nebartva.example.test/v1/management/grants/validate", "", "https://nebartva.example.test"},
	{"alder", "https://alder.example.test/nebartva/validate", "", "https://alder.example.test"},
	{"birch", "https://birch.example.test/grants/validate", "", "https://birch.example.test"},
	{"cedar", "https://cedar.example.test/api/nebartva/validate", "", "https://cedar.example.test"},
	{"dogwood", "https://dogwood.example.test/api/nebartva/v1/validate", "", "https://dogwood.example.test"},
	{"elm", "https://elm.example.test/nebartva/validate", "", "https://elm.example.test"},
	{"fir", "https://fir.example.test/grants/validate", "", "https://fir.example.test"},
	{"ginkgo", "https://ginkgo.example.test/api/nebartva/validate", "", "https://ginkgo.example.test"},
	{"hazel", "https://hazel.example.test/api/nebartva/v1/validate", "", "https://hazel.example.test"},
	{"holly", "https://holly.example.test/nebartva/validate", "", "https://holly.example.test"},
	{"juniper", "https://juniper.example.test/grants/validate", "", "https://juniper.example.test"},
	{"larch", "https://larch.example.test/api/nebartva/validate", "", "https://larch.example.test"},
	{"linden", "https://linden.example.test/api/nebartva/v1/validate", "", "https://linden.example.test"},
	{"magnolia", "https://magnolia.example.test/nebartva/validate", "", "https://magnolia.example.test"},
	{"maple", "https://maple.example.test/grants/validate", "", "https://maple.example.test"},
	{"oak", "https://oak.example.test/api/nebartva/validate", "", "https://oak.example.test"},
	{"olive", "https://olive.example.test/api/nebartva/v1/validate", "", "https://olive.example.test"},
	{"palm", "https://palm.example.test/nebartva/validate", "", "https://palm.example.test"},
	{"pine", "https://pine.example.test/grants/validate", "", "https://pine.example.test"},
	{"poplar", "https://poplar.example.test/api/nebartva/validate", "", "https://poplar.example.test"},
	{"redwood", "https://redwood.example.test/api/nebartva/v1/validate", "", "https://redwood.example.test"},
	{"rowan", "https://rowan.example.test/nebartva/validate", "", "https://rowan.example.test"},
	{"sequoia", "https://sequoia.example.test/grants/validate", "", "https://sequoia.example.test"},
	{"spruce", "https://spruce.example.test/api/nebartva/validate", "", "https://spruce.example.test"},
	{"sumac", "https://sumac.example.test/api/nebartva/v1/validate", "", "https://sumac.example.test"},
	{"sycamore", "https://sycamore.example.test/nebartva/validate", "", "https://sycamore.example.test"},
	{"tamarack", "https://tamarack.example.test/grants/validate", "", "https://tamarack.example.test"},
	{"teak", "https://teak.example.test/api/nebartva/validate", "", "https://teak.example.test"},
	{"walnut", "https://walnut.example.test/api/nebartva/v1/validate", "", "https://walnut.example.test"},
	{"willow", "https://willow.example.test/nebartva/validate", "", "https://willow.example.test"},
	{"yew", "https://yew.example.test/grants/validate", "", "https://yew.example.test"},
	{"acacia", "https://acacia.example.test/api/nebartva/validate", "", "https://acacia.example.test"},
}

const legacyServicesTable = `CREATE TABLE services (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  validation_url TEXT NOT NULL,
  revocation_url TEXT NOT NULL DEFAULT '',
  callback_token_hash TEXT NOT NULL,
	callback_last_checked_at INTEGER,
	callback_last_success_at INTEGER,
	callback_last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
, archived_at INTEGER, revision INTEGER NOT NULL DEFAULT 1)`

// buildSchemaTenDatabase writes a schema 10 database with the registry-shaped
// registrations: the legacy services table with full callback URLs, sealed
// legacy registration material, live and revoked grants, revocation outbox
// rows, and one archived service. It returns the data directory.
func buildSchemaTenDatabase(t *testing.T, registrations []legacyRegistration, now time.Time) (string, *config.Config) {
	t.Helper()
	directory := t.TempDir()
	persistent, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}}}
	services := make([]config.ServiceConfig, 0, len(registrations))
	has := map[string]bool{}
	for _, item := range registrations {
		has[item.id] = true
		if item.id == domain.ManagementServiceID {
			continue
		}
		services = append(services, config.ServiceConfig{ID: item.id, DisplayName: "Display " + item.id, Enabled: true, ServiceTokens: []config.Secret{config.Secret(item.id + "-service-token-at-least-32-bytes")}, CallbackOrigin: item.origin, ValidationCallbackToken: config.Secret(item.id + "-callback-token-at-least-32-bytes")})
	}
	cfg.Services = services
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	if has[domain.ManagementServiceID] {
		if err := persistent.EnsureManagementService(t.Context(), "https://nebartva.example.test", now); err != nil {
			t.Fatal(err)
		}
	}
	if has["linden"] {
		fixture := &grantFixture{t: t, store: persistent, principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}}
		fixture.seed("tickets", nil, now)
		fixture.seed("tickets-runner", nil, now)
		revoked := fixture.seed("beech", nil, now)
		if err := persistent.RevokeGrant(t.Context(), revoked.ID, "human", "operator", "fixture", now); err != nil {
			t.Fatal(err)
		}
		fixture.seed("chestnut-shared", nil, now)
		archived, err := persistent.ServiceRegistration(t.Context(), "linden")
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := persistent.ArchiveService(t.Context(), "linden", archived.Revision, "operator", now); err != nil {
			t.Fatal(err)
		}
	}
	// Reseal every registration in the pre-11 material shape.
	tx, err := persistent.db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range registrations {
		material, err := persistent.ServiceMaterial(t.Context(), item.id)
		if err != nil {
			t.Fatal(err)
		}
		legacy := legacyServiceMaterial{ID: material.ID, DisplayName: material.DisplayName, Enabled: material.Enabled, ServiceTokens: material.ServiceTokens, ValidationURL: item.validationURL, ValidationCallbackToken: material.ValidationCallbackToken, RevocationURL: item.revocationURL}
		if err := persistent.sealMaterialTx(t.Context(), tx, "service", item.id, legacy); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	persistent.Close()

	// Rebuild the services table in its schema 10 shape, keeping every row.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	statements := []string{
		`PRAGMA foreign_keys=OFF`,
		`BEGIN`,
		strings.Replace(legacyServicesTable, "CREATE TABLE services", "CREATE TABLE services_v10", 1),
		`INSERT INTO services_v10(id,display_name,enabled,validation_url,revocation_url,callback_token_hash,callback_last_checked_at,callback_last_success_at,callback_last_error,created_at,updated_at,archived_at,revision) SELECT id,display_name,enabled,'','',callback_token_hash,callback_last_checked_at,callback_last_success_at,callback_last_error,created_at,updated_at,archived_at,revision FROM services`,
		`DROP TABLE services`,
		`ALTER TABLE services_v10 RENAME TO services`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	for _, item := range registrations {
		result, err := db.Exec(`UPDATE services SET validation_url=?,revocation_url=?,callback_last_checked_at=1,callback_last_success_at=1 WHERE id=?`, item.validationURL, item.revocationURL, item.id)
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := result.RowsAffected(); n != 1 {
			t.Fatalf("fixture service %s missing", item.id)
		}
	}
	for _, statement := range []string{`DELETE FROM audit_events`, `PRAGMA user_version=10`, `COMMIT`, `PRAGMA foreign_keys=ON`} {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	return directory, &config.Config{Identity: cfg.Identity}
}

func TestSchemaElevenMigratesRegistryShapedRegistrations(t *testing.T) {
	now := time.Unix(1_793_900_000, 0).UTC()
	if len(registryShapedRegistrations) != 37 {
		t.Fatalf("fixture has %d registrations", len(registryShapedRegistrations))
	}
	directory, cfg := buildSchemaTenDatabase(t, registryShapedRegistrations, now)

	var before struct{ grants, notifications, tokens, archived int }
	snapshot := func(db *sql.DB) (counts struct{ grants, notifications, tokens, archived int }) {
		t.Helper()
		for query, target := range map[string]*int{
			`SELECT COUNT(*) FROM grants`:                                 &counts.grants,
			`SELECT COUNT(*) FROM grant_revocation_notifications`:         &counts.notifications,
			`SELECT COUNT(*) FROM service_tokens WHERE enabled=1`:         &counts.tokens,
			`SELECT COUNT(*) FROM services WHERE archived_at IS NOT NULL`: &counts.archived,
		} {
			if err := db.QueryRow(query).Scan(target); err != nil {
				t.Fatal(err)
			}
		}
		return counts
	}
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	before = snapshot(raw)
	raw.Close()
	if before.grants != 4 || before.notifications != 1 || before.archived != 1 {
		t.Fatalf("fixture counts=%+v", before)
	}

	verify := func(persistent *Store) {
		t.Helper()
		var version int
		if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		var legacyColumns int
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name IN ('validation_url','revocation_url')`).Scan(&legacyColumns); err != nil || legacyColumns != 0 {
			t.Fatalf("legacy columns=%d err=%v", legacyColumns, err)
		}
		origins := map[string]string{}
		rows, err := persistent.db.Query(`SELECT id,callback_origin FROM services`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id, origin string
			if err := rows.Scan(&id, &origin); err != nil {
				t.Fatal(err)
			}
			origins[id] = origin
		}
		rows.Close()
		if len(origins) != len(registryShapedRegistrations) {
			t.Fatalf("services=%d", len(origins))
		}
		for _, item := range registryShapedRegistrations {
			if origins[item.id] != item.origin || !config.ValidCallbackOrigin(origins[item.id]) {
				t.Fatalf("%s origin=%q want %q", item.id, origins[item.id], item.origin)
			}
		}
		if origins["tickets"] != origins["tickets-runner"] || origins["chestnut-shared"] != "https://shared.example.test" {
			t.Fatalf("edge cases: %v", origins)
		}
		if after := snapshot(persistent.db); after != before {
			t.Fatalf("migration changed data: before=%+v after=%+v", before, after)
		}
		var violations int
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&violations); err != nil || violations != 0 {
			t.Fatalf("foreign key violations=%d err=%v", violations, err)
		}
		var integrity string
		if err := persistent.db.QueryRow(`PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
			t.Fatalf("integrity=%q err=%v", integrity, err)
		}
		// One audit event per service preserves the discarded URLs.
		var audits int
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.callback_origin_migrated'`).Scan(&audits); err != nil || audits != len(registryShapedRegistrations) {
			t.Fatalf("migration audits=%d err=%v", audits, err)
		}
		var metadata string
		if err := persistent.db.QueryRow(`SELECT metadata FROM audit_events WHERE event_type='service.callback_origin_migrated' AND object_id='chestnut'`).Scan(&metadata); err != nil {
			t.Fatal(err)
		}
		var recorded map[string]string
		if err := json.Unmarshal([]byte(metadata), &recorded); err != nil || recorded["callback_origin"] != "https://chestnut.example.test" || recorded["previous_validation_url"] != "https://chestnut.example.test/api/grants/validate" || recorded["previous_revocation_url"] != "https://chestnut.example.test/api/grants/revoked" {
			t.Fatalf("audit metadata=%s err=%v", metadata, err)
		}
	}

	// The migration runs on open, before any registration key exists.
	persistent, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	verify(persistent)
	persistent.Close()
	// Reopening is a no-op.
	persistent, err = Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	verify(persistent)

	// Startup reseals the legacy material once, as callback origins.
	materials := func() map[string]string {
		t.Helper()
		stored := map[string]string{}
		rows, err := persistent.db.Query(`SELECT id,material FROM operator_registrations WHERE kind='service'`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, material string
			if err := rows.Scan(&id, &material); err != nil {
				t.Fatal(err)
			}
			stored[id] = material
		}
		return stored
	}
	legacyMaterial := materials()
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.EnsureManagementService(t.Context(), "https://nebartva.example.test", now); err != nil {
		t.Fatal(err)
	}
	resealed := materials()
	aead, err := persistent.registrationCipher()
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range registryShapedRegistrations {
		if resealed[item.id] == legacyMaterial[item.id] {
			t.Fatalf("%s material not resealed", item.id)
		}
		sealed, _ := base64.RawURLEncoding.DecodeString(resealed[item.id])
		plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte("service:"+item.id))
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal(plain, &fields); err != nil || fields["CallbackOrigin"] != item.origin || fields["ValidationURL"] != nil || fields["RevocationURL"] != nil {
			t.Fatalf("%s material=%v err=%v", item.id, fields, err)
		}
		material, err := persistent.ServiceMaterial(t.Context(), item.id)
		if err != nil || material.CallbackOrigin != item.origin || material.ValidationCallbackToken.Value() != item.id+"-callback-token-at-least-32-bytes" && item.id != domain.ManagementServiceID {
			t.Fatalf("%s material=%#v err=%v", item.id, material, err)
		}
	}
	// Services keep authenticating, now carrying their callback origin.
	service, err := persistent.AuthenticateService(t.Context(), "tickets-runner-service-token-at-least-32-bytes")
	if err != nil || service.ID != "tickets-runner" || service.CallbackOrigin != "https://tickets.example.test" {
		t.Fatalf("service=%#v err=%v", service, err)
	}
	registration, err := persistent.ServiceRegistration(t.Context(), "chestnut-shared")
	if err != nil || registration.ValidationURL != "https://shared.example.test/.well-known/nebartva/validate" || registration.RevocationURL != "https://shared.example.test/.well-known/nebartva/revocations" {
		t.Fatalf("registration=%#v err=%v", registration, err)
	}
	var derived int
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.callback_origin_derived'`).Scan(&derived); err != nil || derived != 0 {
		t.Fatalf("management origin rewritten: %d err=%v", derived, err)
	}
	// A second startup has nothing left to reseal.
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	for id, material := range materials() {
		if material != resealed[id] {
			t.Fatalf("%s material resealed again", id)
		}
	}
}

// A registration whose stored URL has no valid HTTPS origin stops startup and
// leaves the database exactly as it was.
func TestSchemaElevenMigrationIsAtomic(t *testing.T) {
	now := time.Unix(1_793_900_000, 0).UTC()
	registrations := []legacyRegistration{
		{"viewer", "https://viewer.example.test/api/nebartva/validate", "", "https://viewer.example.test"},
		{"broken", "https://broken.example/validate", "", "https://broken.example"},
	}
	directory, _ := buildSchemaTenDatabase(t, registrations, now)
	db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE services SET validation_url='http://broken.example/validate' WHERE id='broken'`); err != nil {
		t.Fatal(err)
	}
	if persistent, err := Open(t.Context(), directory); err == nil {
		persistent.Close()
		t.Fatal("unmappable callback URL migrated")
	} else if !strings.Contains(err.Error(), `service "broken"`) {
		t.Fatalf("error=%v", err)
	}
	var version, legacyColumns, originColumns, audits int
	var validationURL string
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 10 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name IN ('validation_url','revocation_url')`).Scan(&legacyColumns); err != nil || legacyColumns != 2 {
		t.Fatalf("legacy columns=%d err=%v", legacyColumns, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='callback_origin'`).Scan(&originColumns); err != nil || originColumns != 0 {
		t.Fatalf("origin column=%d err=%v", originColumns, err)
	}
	if err := db.QueryRow(`SELECT validation_url FROM services WHERE id='viewer'`).Scan(&validationURL); err != nil || validationURL != "https://viewer.example.test/api/nebartva/validate" {
		t.Fatalf("viewer validation_url=%q err=%v", validationURL, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM audit_events`).Scan(&audits); err != nil || audits != 0 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
}

// Fresh databases start at the current schema with only the callback origin
// column.
func TestFreshDatabaseHasOnlyCallbackOrigin(t *testing.T) {
	persistent, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	var version, legacyColumns, originColumns int
	if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name IN ('validation_url','revocation_url')`).Scan(&legacyColumns); err != nil || legacyColumns != 0 {
		t.Fatalf("legacy columns=%d err=%v", legacyColumns, err)
	}
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='callback_origin'`).Scan(&originColumns); err != nil || originColumns != 1 {
		t.Fatalf("origin column=%d err=%v", originColumns, err)
	}
}
