package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func exposeSessionIDConfig() *config.Config {
	return &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Services: []config.ServiceConfig{
			{ID: "binder", DisplayName: "Binder", Enabled: true, ServiceTokens: []config.Secret{"binder-token"}, CallbackOrigin: "https://binder.test", ValidationCallbackToken: "binder-callback"},
			{ID: "other", DisplayName: "Other", Enabled: true, ServiceTokens: []config.Secret{"other-token"}, CallbackOrigin: "https://other.test", ValidationCallbackToken: "other-callback"},
		},
	}
}

// The registration flag defaults off, is saved in both the service row and
// the sealed material, is audited when it changes, and survives restarts
// whose legacy configuration does not set it.
func TestExposeSessionIDIsPersistedAuditedAndDurable(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_793_900_000, 0).UTC()
	directory := t.TempDir()
	persistent, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.Bootstrap(ctx, exposeSessionIDConfig(), now); err != nil {
		t.Fatal(err)
	}
	state := func(s *Store, id, token string) (authenticated, service, registration, material bool) {
		t.Helper()
		a, err := s.AuthenticateService(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		b, err := s.Service(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		c, err := s.ServiceRegistration(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		d, err := s.ServiceMaterial(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return a.ExposeSessionID, b.ExposeSessionID, c.ExposeSessionID, d.ExposeSessionID
	}
	if a, b, c, d := state(persistent, "binder", "binder-token"); a || b || c || d {
		t.Fatalf("default exposes the session ID: %v %v %v %v", a, b, c, d)
	}
	audits := func(s *Store) int {
		t.Helper()
		var count int
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.session_id_exposure_changed' AND object_id='binder'`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	registration, err := persistent.ServiceRegistration(ctx, "binder")
	if err != nil {
		t.Fatal(err)
	}
	material, err := persistent.ServiceMaterial(ctx, "binder")
	if err != nil {
		t.Fatal(err)
	}
	material.ExposeSessionID = true
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", registration.Revision, now); err != nil {
		t.Fatal(err)
	}
	if a, b, c, d := state(persistent, "binder", "binder-token"); !a || !b || !c || !d {
		t.Fatalf("flag not saved: %v %v %v %v", a, b, c, d)
	}
	if a, _, _, _ := state(persistent, "other", "other-token"); a {
		t.Fatal("flag leaked to another service")
	}
	if got := audits(persistent); got != 1 {
		t.Fatalf("exposure audits=%d", got)
	}
	// An unchanged save is not another exposure change.
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", 0, now); err != nil {
		t.Fatal(err)
	}
	if got := audits(persistent); got != 1 {
		t.Fatalf("unchanged save audited: %d", got)
	}
	snapshot, err := persistent.OperatorSnapshot(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, row := range snapshot.Services {
		if row["id"] == "binder" {
			found = row["expose_session_id"] == true
		}
	}
	if !found {
		t.Fatalf("snapshot lacks the flag: %#v", snapshot.Services)
	}
	page, err := persistent.ServiceRegistrations(ctx, HistoryQuery{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range page.Items {
		if want := item["id"] == "binder"; item["expose_session_id"] != want {
			t.Fatalf("service listing flag: %#v", item)
		}
	}
	persistent.Close()

	// Durable material takes precedence over legacy YAML on restart.
	persistent, err = Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(ctx, exposeSessionIDConfig(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if a, b, c, d := state(persistent, "binder", "binder-token"); !a || !b || !c || !d {
		t.Fatalf("restart reset the flag: %v %v %v %v", a, b, c, d)
	}
	material.ExposeSessionID = false
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", 0, now); err != nil {
		t.Fatal(err)
	}
	if a, b, c, d := state(persistent, "binder", "binder-token"); a || b || c || d {
		t.Fatalf("flag not cleared: %v %v %v %v", a, b, c, d)
	}
	if got := audits(persistent); got != 2 {
		t.Fatalf("exposure audits after clearing=%d", got)
	}
}

// Schema 12 adds the column to a schema 11 database with every existing
// service left unexposed.
func TestSchemaTwelveAddsExposeSessionID(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_793_900_000, 0).UTC()
	directory := t.TempDir()
	persistent, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.Bootstrap(ctx, exposeSessionIDConfig(), now); err != nil {
		t.Fatal(err)
	}
	persistent.Close()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`ALTER TABLE services DROP COLUMN expose_session_id`, `PRAGMA user_version=11`} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	raw.Close()
	for range 2 {
		persistent, err = Open(ctx, directory)
		if err != nil {
			t.Fatal(err)
		}
		var version, exposed, columns int
		if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
			t.Fatalf("version=%d err=%v", version, err)
		}
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='expose_session_id'`).Scan(&columns); err != nil || columns != 1 {
			t.Fatalf("columns=%d err=%v", columns, err)
		}
		if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM services WHERE expose_session_id<>0`).Scan(&exposed); err != nil || exposed != 0 {
			t.Fatalf("exposed=%d err=%v", exposed, err)
		}
		if _, err := persistent.db.Exec(`UPDATE services SET expose_session_id=2 WHERE id='binder'`); err == nil {
			t.Fatal("flag accepts a non-boolean")
		}
		persistent.Close()
	}
}

// Schema 13 adds expose_principal_on_denial to a schema 12 database, left
// off for every service; saving it persists it in the row and the material
// and audits the change.
func TestSchemaThirteenAddsExposePrincipalOnDenial(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_793_900_000, 0).UTC()
	directory := t.TempDir()
	persistent, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	if err := persistent.Bootstrap(ctx, exposeSessionIDConfig(), now); err != nil {
		t.Fatal(err)
	}
	persistent.Close()
	raw, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{`ALTER TABLE services DROP COLUMN expose_principal_on_denial`, `PRAGMA user_version=12`} {
		if _, err := raw.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	raw.Close()
	persistent, err = Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	var version, exposed int
	if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM services WHERE expose_principal_on_denial<>0`).Scan(&exposed); err != nil || exposed != 0 {
		t.Fatalf("exposed=%d err=%v", exposed, err)
	}
	if err := persistent.Bootstrap(ctx, exposeSessionIDConfig(), now); err != nil {
		t.Fatal(err)
	}
	material, err := persistent.ServiceMaterial(ctx, "other")
	if err != nil {
		t.Fatal(err)
	}
	material.ExposePrincipalOnDenial = true
	if err := persistent.SaveServiceAs(ctx, material, false, "human", "carlos", 0, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.AuthenticateService(ctx, "other-token")
	if err != nil || !service.ExposePrincipalOnDenial || service.ExposeSessionID {
		t.Fatalf("service=%#v err=%v", service, err)
	}
	registration, err := persistent.ServiceRegistration(ctx, "other")
	if err != nil || !registration.ExposePrincipalOnDenial {
		t.Fatalf("registration=%#v err=%v", registration, err)
	}
	if stored, err := persistent.ServiceMaterial(ctx, "other"); err != nil || !stored.ExposePrincipalOnDenial {
		t.Fatalf("material=%v err=%v", stored.ExposePrincipalOnDenial, err)
	}
	var audits int
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM audit_events WHERE event_type='service.principal_on_denial_exposure_changed' AND object_id='other'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audits=%d err=%v", audits, err)
	}
}
