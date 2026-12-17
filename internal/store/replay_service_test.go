package store

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestReplayServiceMigrationAndConsumption(t *testing.T) {
	now := time.Unix(1_788_100_000, 0).UTC()
	directory := t.TempDir()
	// A version 7 replay table has no service_id column.
	db, err := sql.Open("sqlite", "file:"+filepath.Join(directory, "nebartva.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE request_attestation_replays (signer_id TEXT NOT NULL, jti TEXT NOT NULL, request_fingerprint TEXT NOT NULL, decision_snapshot TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY(signer_id,jti));
INSERT INTO request_attestation_replays VALUES('ark','legacy-jti','f','{"allowed":true}',1,2);
PRAGMA user_version=7;`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	persistent, err := Open(t.Context(), directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	var version int
	if err := persistent.db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil || version != 16 {
		t.Fatalf("version=%d err=%v", version, err)
	}
	// Rows written before the upgrade name no service and prove nothing.
	if consumed, err := persistent.AttestationConsumed(t.Context(), "ilekun", "ark", "legacy-jti"); err != nil || consumed {
		t.Fatalf("legacy row consumed=%v err=%v", consumed, err)
	}
	if _, _, err := persistent.ClaimAuthentication(t.Context(), "ilekun", "ark", "authenticated-jti", "f", now.Add(time.Minute), now); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		service, jti string
		want         bool
	}{
		{"ilekun", "authenticated-jti", true},
		{"inventory", "authenticated-jti", false},
		{"ilekun", "unknown-jti", false},
	} {
		if consumed, err := persistent.AttestationConsumed(t.Context(), test.service, "ark", test.jti); err != nil || consumed != test.want {
			t.Fatalf("%s/%s consumed=%v err=%v", test.service, test.jti, consumed, err)
		}
	}
	for jti, snapshot := range map[string]string{"allowed-jti": `{"allowed":true,"grant_id":"g"}`, "denied-jti": `{"allowed":false,"reason":"no_matching_grant"}`} {
		if _, err := persistent.db.Exec(`INSERT INTO request_attestation_replays(signer_id,jti,request_fingerprint,decision_snapshot,created_at,expires_at,service_id) VALUES('ark',?,'f',?,1,2,'ilekun')`, jti, snapshot); err != nil {
			t.Fatal(err)
		}
	}
	if consumed, _ := persistent.AttestationConsumed(t.Context(), "ilekun", "ark", "allowed-jti"); !consumed {
		t.Fatal("allowed authorization not counted as consumption")
	}
	if consumed, _ := persistent.AttestationConsumed(t.Context(), "ilekun", "ark", "denied-jti"); consumed {
		t.Fatal("denied authorization counted as consumption")
	}
}
