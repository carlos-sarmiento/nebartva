package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testdata/schema15.db was written by the schema 15 binary:
// service.notes as a service principal with a keyless agents row, a
// standing notifier grant (the only service grant), a timed inventory
// grant, and a pending timed request; and agent agent-a with a timed grant and
// a pending standing request.
func TestSchema16MakesServiceIdentitiesTheirOwnOwnerKind(t *testing.T) {
	ctx := t.Context()
	// The fixture's clock (1788200000) plus one minute: its timed grants are live.
	previous := migrationNow
	migrationNow = func() time.Time { return time.Unix(1_788_200_060, 0) }
	t.Cleanup(func() { migrationNow = previous })
	dir := t.TempDir()
	data, err := os.ReadFile("testdata/schema15.db")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nebartva.db"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	query := func(q string, args ...any) string {
		t.Helper()
		rows, err := s.db.QueryContext(ctx, q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var lines []string
		columns, _ := rows.Columns()
		for rows.Next() {
			values := make([]sql.NullString, len(columns))
			pointers := make([]any, len(values))
			for i := range values {
				pointers[i] = &values[i]
			}
			if err := rows.Scan(pointers...); err != nil {
				t.Fatal(err)
			}
			var parts []string
			for _, v := range values {
				parts = append(parts, v.String)
			}
			lines = append(lines, strings.Join(parts, "|"))
		}
		return strings.Join(lines, "\n")
	}
	if got := query(`PRAGMA user_version`); got != "16" {
		t.Fatalf("version %s", got)
	}
	for _, table := range ownedTables {
		if ddl := query(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table); strings.Contains(ddl, "REFERENCES agents") || !strings.Contains(ddl, "owner_kind") {
			t.Fatalf("%s still owned by agents: %s", table, ddl)
		}
	}
	if got := query(`SELECT name FROM sqlite_master WHERE name IN ('service_principals','service_principal_keys')`); got != "" {
		t.Fatalf("legacy tables left: %s", got)
	}
	if got := query(`SELECT id,enabled,enrolled_by FROM service_identities`); got != "service.notes|1|operator" {
		t.Fatalf("identities %q", got)
	}
	if got := query(`SELECT COUNT(*) FROM service_identity_keys WHERE identity_id='service.notes'`); got != "1" {
		t.Fatalf("keys %q", got)
	}
	if got := query(`SELECT COUNT(*) FROM agents WHERE id='service.notes'`); got != "0" {
		t.Fatalf("keyless agents row left")
	}
	// The standing grant survives; the timed one is revoked; the timed
	// request is denied. The agent's rows are untouched.
	if got := query(`SELECT owner_kind,service_id,expires_at IS NULL,revoked_at IS NULL FROM grants ORDER BY owner_kind,service_id`); got != "agent|inventory|0|1\nservice|inventory|0|0\nservice|notifier|1|1" {
		t.Fatalf("grants\n%s", got)
	}
	if got := query(`SELECT owner_kind,service_id,status FROM requests ORDER BY owner_kind,service_id,status`); got != "agent|inventory|approved\nagent|notifier|pending\nservice|inventory|approved\nservice|notes|denied\nservice|notifier|approved" {
		t.Fatalf("requests\n%s", got)
	}
	if got := query(`SELECT COUNT(*) FROM grant_revocation_notifications`); got != "1" {
		t.Fatalf("revocation notifications %s", got)
	}
	for _, index := range []string{"requests_one_pending_duplicate", "requests_pending_expiry", "requests_created", "grants_authorize", "grant_release_requests_one_pending"} {
		if query(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, index) == "" {
			t.Fatalf("index %s missing", index)
		}
	}
	if got := query(`PRAGMA foreign_key_check`); got != "" {
		t.Fatalf("foreign keys: %s", got)
	}
	// The triggers stand in for the dropped foreign key.
	now := time.Now().Unix()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO requests(id,duplicate_key,agent_id,owner_kind,session_fingerprint,service_id,origin,channel_adapter,channel_target,purpose,raw_type,raw_payload,requested_option,canonical_type,canonical_payload,validation_snapshot,decision_nonce_hash,status,notification_state,created_at,expires_at) VALUES('x','x','nobody','agent','','inventory','agent','operator','ui','','','{}','{"scope":"agent","standing":true}','','{}','{}','','pending','pending',?,0)`, now); err == nil || !strings.Contains(err.Error(), "owner_not_registered") {
		t.Fatalf("unregistered owner err=%v", err)
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO requests(id,duplicate_key,agent_id,owner_kind,session_fingerprint,service_id,origin,channel_adapter,channel_target,purpose,raw_type,raw_payload,requested_option,canonical_type,canonical_payload,validation_snapshot,decision_nonce_hash,status,notification_state,created_at,expires_at) VALUES('y','y','service.notes','service','','inventory','agent','operator','ui','','','{}','{"scope":"agent","ttl_seconds":60}','','{}','{}','','pending','pending',?,0)`, now); err == nil || !strings.Contains(err.Error(), "service_identity_standing_only") {
		t.Fatalf("timed service request err=%v", err)
	}
	// A second open is a no-op.
	s.Close()
	again, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}
