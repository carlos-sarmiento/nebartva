package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

// Service identities are first-party services that sign their own requests
// with ML-DSA-65 keys. They are their own
// kind of identity, not agents: requests, grants and release requests record
// owner_kind 'service' and reference service_identities, never agents. Schema
// 15 introduced them as "service principals" with a keyless agents row each;
// schema 16 gives them their own owner kind and drops those rows.

// servicePrincipalSchema is the schema 15 shape, kept so an old database
// replays its migrations in order before schema 16 replaces it.
const servicePrincipalSchema = `
CREATE TABLE IF NOT EXISTS service_principals (
  id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_principal_keys (
  principal_id TEXT NOT NULL REFERENCES service_principals(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(principal_id, public_key)
);`

const serviceIdentitySchema = `
CREATE TABLE IF NOT EXISTS service_identities (
  id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  enrolled_by TEXT NOT NULL CHECK (enrolled_by IN ('operator','self')),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_identity_keys (
  identity_id TEXT NOT NULL REFERENCES service_identities(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  PRIMARY KEY(identity_id, public_key)
);`

// ownerIntegrityTriggers replace the agents(id) foreign keys that requests,
// grants and grant_release_requests carried before schema 16: the owner must
// exist in the registry its owner_kind names. A service identity may only
// ever hold standing agent-scoped grants.
const ownerIntegrityTriggers = `
CREATE TRIGGER IF NOT EXISTS requests_owner_exists BEFORE INSERT ON requests
WHEN (NEW.owner_kind='agent' AND NOT EXISTS (SELECT 1 FROM agents WHERE id=NEW.agent_id))
  OR (NEW.owner_kind='service' AND NOT EXISTS (SELECT 1 FROM service_identities WHERE id=NEW.agent_id))
BEGIN SELECT RAISE(ABORT, 'owner_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS requests_service_standing BEFORE INSERT ON requests
WHEN NEW.owner_kind='service' AND (json_extract(NEW.requested_option,'$.standing') IS NOT 1 OR json_extract(NEW.requested_option,'$.scope') IS NOT 'agent')
BEGIN SELECT RAISE(ABORT, 'service_identity_standing_only'); END;
CREATE TRIGGER IF NOT EXISTS grants_owner_exists BEFORE INSERT ON grants
WHEN (NEW.owner_kind='agent' AND NOT EXISTS (SELECT 1 FROM agents WHERE id=NEW.agent_id))
  OR (NEW.owner_kind='service' AND NOT EXISTS (SELECT 1 FROM service_identities WHERE id=NEW.agent_id))
BEGIN SELECT RAISE(ABORT, 'owner_not_registered'); END;
CREATE TRIGGER IF NOT EXISTS grants_service_standing BEFORE INSERT ON grants
WHEN NEW.owner_kind='service' AND (NEW.expires_at IS NOT NULL OR NEW.scope<>'agent')
BEGIN SELECT RAISE(ABORT, 'service_identity_standing_only'); END;
CREATE TRIGGER IF NOT EXISTS grant_release_requests_owner_exists BEFORE INSERT ON grant_release_requests
WHEN (NEW.owner_kind='agent' AND NOT EXISTS (SELECT 1 FROM agents WHERE id=NEW.agent_id))
  OR (NEW.owner_kind='service' AND NOT EXISTS (SELECT 1 FROM service_identities WHERE id=NEW.agent_id))
BEGIN SELECT RAISE(ABORT, 'owner_not_registered'); END;`

var (
	ErrServiceIdentityExists   = errors.New("service_identity_exists")
	ErrServiceIdentityConflict = errors.New("service_identity_etag_conflict")
	ErrServiceIdentityActive   = errors.New("service_identity_active")
	// ErrServiceNotEnrollable refuses enrollment for a service that has no
	// enabled registration, or is the authority's own management service.
	ErrServiceNotEnrollable = errors.New("service_not_enrollable")
)

// ErrServiceIdentityStandingOnly refuses anything but a standing
// agent-scoped grant for a service identity.
var ErrServiceIdentityStandingOnly = errors.New("service_identity_standing_only")

// ApprovalOptionsFor lists the options an operator may approve a request
// with: the requested option and the service's alternatives, and for a
// service identity only the standing agent-scoped ones.
func ApprovalOptionsFor(ownerKind string, validation domain.ValidationResponse) []domain.Option {
	options := append([]domain.Option{validation.RequestedOption}, validation.ApprovalOptions...)
	if ownerKind != OwnerService {
		return options
	}
	standing := options[:0:0]
	for _, option := range options {
		if option.Standing && option.Scope == domain.ScopeAgent {
			standing = append(standing, option)
		}
	}
	return standing
}

// RequestGrant is the grant an approved request produced, and whether it is
// still live.
type RequestGrant struct {
	ID     string
	Active bool
}

// GrantForRequest finds the grant an approved request produced.
func (s *Store) GrantForRequest(ctx context.Context, requestID string, now time.Time) (RequestGrant, error) {
	var grant RequestGrant
	err := s.db.QueryRowContext(ctx, `SELECT id,revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) FROM grants WHERE request_id=?`, now.Unix(), requestID).Scan(&grant.ID, &grant.Active)
	if errors.Is(err, sql.ErrNoRows) {
		return grant, ErrNotFound
	}
	return grant, err
}

// Owner kinds of requests, grants and release requests.
const (
	OwnerAgent   = "agent"
	OwnerService = "service"
)

// Who created a service identity: an operator or management agent, or the
// service itself through enrollment.
const (
	EnrolledByOperator = "operator"
	EnrolledBySelf     = "self"
)

func (s *Store) migrateServiceIdentities(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, servicePrincipalSchema); err != nil {
		return fmt.Errorf("migrate sqlite service_principals: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=15`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// migrationNow is the clock schema migrations read; tests pin it.
var migrationNow = time.Now

// ownedTables are rebuilt by schema 16 without their agents(id) foreign key.
var ownedTables = []string{"requests", "grants", "grant_release_requests"}

const legacyOwnerColumn = "agent_id TEXT NOT NULL REFERENCES agents(id),"

// migrateServiceIdentityOwners (schema 16) makes service identities their
// own owner kind. It rebuilds requests, grants and grant_release_requests
// with an owner_kind column instead of the agents(id) foreign key, moves
// service_principals to service_identities, drops the keyless agents rows,
// and revokes every time-limited service grant and denies every pending
// time-limited service request: service identities hold standing grants only.
func (s *Store) migrateServiceIdentityOwners(ctx context.Context, now time.Time) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	// SQLite ignores this pragma inside a transaction, and a table rebuild
	// must not cascade or fail on the tables that reference it.
	if _, err := conn.ExecContext(ctx, `PRAGMA foreign_keys=OFF`); err != nil {
		return err
	}
	defer conn.ExecContext(context.WithoutCancel(ctx), `PRAGMA foreign_keys=ON`)
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, table := range ownedTables {
		var ddl string
		if err := tx.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl); err != nil {
			return fmt.Errorf("inspect sqlite %s: %w", table, err)
		}
		columns, err := tableColumns(ctx, tx, table)
		if err != nil {
			return err
		}
		if slices.Contains(columns, "owner_kind") {
			continue // Created by this binary: already owner_kind shaped.
		}
		if !strings.Contains(ddl, legacyOwnerColumn) {
			// No agents foreign key to drop: adding the column is enough.
			for _, statement := range []string{
				`ALTER TABLE ` + table + ` ADD COLUMN owner_kind TEXT NOT NULL DEFAULT 'agent' CHECK (owner_kind IN ('agent','service'))`,
				`UPDATE ` + table + ` SET owner_kind='service' WHERE agent_id IN (SELECT id FROM service_principals)`,
			} {
				if _, err := tx.ExecContext(ctx, statement); err != nil {
					return fmt.Errorf("migrate sqlite %s owner: %w", table, err)
				}
			}
			continue
		}
		next := strings.Replace(ddl, legacyOwnerColumn, "agent_id TEXT NOT NULL,\n  owner_kind TEXT NOT NULL DEFAULT 'agent' CHECK (owner_kind IN ('agent','service')),", 1)
		next = strings.Replace(next, "CREATE TABLE "+table+" ", "CREATE TABLE "+table+"_v16 ", 1)
		next = strings.Replace(next, "CREATE TABLE \""+table+"\" ", "CREATE TABLE "+table+"_v16 ", 1)
		if !strings.Contains(next, table+"_v16") {
			return fmt.Errorf("rebuild sqlite %s: unexpected table definition", table)
		}
		list := strings.Join(columns, ",")
		for _, statement := range []string{
			next,
			`INSERT INTO ` + table + `_v16(` + list + `) SELECT ` + list + ` FROM ` + table,
			`UPDATE ` + table + `_v16 SET owner_kind='service' WHERE agent_id IN (SELECT id FROM service_principals)`,
			`DROP TABLE ` + table,
			`ALTER TABLE ` + table + `_v16 RENAME TO ` + table,
		} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return fmt.Errorf("rebuild sqlite %s: %w", table, err)
			}
		}
	}
	// DROP TABLE removed the rebuilt tables' indexes; the schema recreates them.
	for _, statement := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS requests_one_pending_duplicate ON requests(duplicate_key) WHERE status = 'pending'`,
		`CREATE INDEX IF NOT EXISTS requests_pending_expiry ON requests(status, expires_at)`,
		`CREATE INDEX IF NOT EXISTS requests_created ON requests(created_at, id)`,
		`CREATE INDEX IF NOT EXISTS grants_authorize ON grants(service_id, agent_id, scope, canonical_type, canonical_payload, expires_at, revoked_at)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS grant_release_requests_one_pending ON grant_release_requests(grant_id) WHERE status = 'pending'`,
		serviceIdentitySchema,
		`INSERT INTO service_identities(id,enabled,enrolled_by,created_at,updated_at) SELECT id,enabled,'operator',created_at,updated_at FROM service_principals`,
		`INSERT INTO service_identity_keys(identity_id,public_key,created_at) SELECT principal_id,public_key,created_at FROM service_principal_keys`,
		`DELETE FROM agents WHERE id IN (SELECT id FROM service_principals)`,
		`DROP TABLE service_principal_keys`,
		`DROP TABLE service_principals`,
	} {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("migrate sqlite service identities: %w", err)
		}
	}
	// Standing only: nothing time-limited survives for a service identity.
	rows, err := tx.QueryContext(ctx, `SELECT id FROM grants WHERE owner_kind='service' AND revoked_at IS NULL AND (expires_at IS NOT NULL OR scope<>'agent') AND (expires_at IS NULL OR expires_at>?) ORDER BY id`, now.Unix())
	if err != nil {
		return err
	}
	var timed []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		timed = append(timed, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range timed {
		if err := revokeGrantTx(ctx, tx, id, "system", "schema-16", "service identities hold standing grants only", now); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE requests SET status='denied',notification_state='settled',decided_by='system:schema-16',decided_at=? WHERE owner_kind='service' AND status='pending' AND (json_extract(requested_option,'$.standing') IS NOT 1 OR json_extract(requested_option,'$.scope') IS NOT 'agent')`, now.Unix()); err != nil {
		return err
	}
	var violations int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_foreign_key_check`).Scan(&violations); err != nil {
		return fmt.Errorf("check sqlite foreign keys: %w", err)
	}
	if violations > 0 {
		return fmt.Errorf("migrate sqlite schema 16: %d foreign key violations", violations)
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=16`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

func tableColumns(ctx context.Context, tx *sql.Tx, table string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT name FROM pragma_table_info(?) ORDER BY cid`, table)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		columns = append(columns, name)
	}
	return columns, rows.Err()
}

// ServiceIdentityRegistration is one service identity. ID is the full
// principal ID, "service.<name>". PublicKeys are unpadded base64url raw
// ML-DSA-65 public keys.
type ServiceIdentityRegistration struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
	// EnrolledBy is "operator" or "self" (the service enrolled itself).
	EnrolledBy string    `json:"enrolled_by"`
	PublicKeys []string  `json:"public_keys"`
	ETag       string    `json:"etag"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

func serviceIdentityTx(ctx context.Context, q agentQuerier, id string) (ServiceIdentityRegistration, error) {
	item := ServiceIdentityRegistration{ID: id, PublicKeys: []string{}}
	var created, updated int64
	err := q.QueryRowContext(ctx, `SELECT enabled,enrolled_by,created_at,updated_at FROM service_identities WHERE id=?`, id).Scan(&item.Enabled, &item.EnrolledBy, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrNotFound
	} else if err != nil {
		return item, err
	}
	rows, err := q.QueryContext(ctx, `SELECT public_key FROM service_identity_keys WHERE identity_id=? ORDER BY public_key`, id)
	if err != nil {
		return item, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return item, err
		}
		item.PublicKeys = append(item.PublicKeys, key)
	}
	if err := rows.Err(); err != nil {
		return item, err
	}
	item.CreatedAt, item.UpdatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC()
	item.ETag = AgentETag(item.Enabled, item.PublicKeys)
	return item, nil
}

// ServiceIdentity reads one service identity.
func (s *Store) ServiceIdentity(ctx context.Context, id string) (ServiceIdentityRegistration, error) {
	return serviceIdentityTx(ctx, s.db, id)
}

// ServiceIdentities lists every service identity ordered by ID.
func (s *Store) ServiceIdentities(ctx context.Context) ([]ServiceIdentityRegistration, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM service_identities ORDER BY id`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	items := make([]ServiceIdentityRegistration, 0, len(ids))
	for _, id := range ids {
		item, err := serviceIdentityTx(ctx, s.db, id)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

// ServiceIdentitySaveResult reports what a save took away.
type ServiceIdentitySaveResult struct {
	KeysAdded     bool
	RevokedGrants int
	Denied        DeniedRequests
}

// SaveServiceIdentityAs creates or replaces a service identity. The caller
// has validated the ID and keys. When a management agent adds a key, the
// principal's live grants are revoked and its pending requests denied in the
// same transaction, whoever made the change.
func (s *Store) SaveServiceIdentityAs(ctx context.Context, id string, enabled bool, keys []string, create bool, actorType, actor, expectedETag string, now time.Time) (ServiceIdentitySaveResult, error) {
	var outcome ServiceIdentitySaveResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, err
	}
	defer tx.Rollback()
	if create {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM service_identities WHERE id=?`, id).Scan(&exists); err != nil {
			return outcome, err
		}
		if exists > 0 {
			return outcome, ErrServiceIdentityExists
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_identities(id,enabled,enrolled_by,created_at,updated_at) VALUES(?,?,?,?,?)`, id, enabled, EnrolledByOperator, now.Unix(), now.Unix()); err != nil {
			return outcome, err
		}
	} else {
		current, err := serviceIdentityTx(ctx, tx, id)
		if err != nil {
			return outcome, err
		}
		if expectedETag != "" && current.ETag != expectedETag {
			return outcome, ErrServiceIdentityConflict
		}
		for _, key := range keys {
			if !slices.Contains(current.PublicKeys, key) {
				outcome.KeysAdded = true
			}
		}
		// Any new key starts with no access, whoever added it.
		if outcome.KeysAdded {
			sel := ManagementSelector{AgentID: id}
			reason := "service identity key added by " + actor
			if outcome.RevokedGrants, err = revokeGrantsTx(ctx, tx, sel, actorType, actor, reason, now); err != nil {
				return outcome, err
			}
			if outcome.Denied, err = denyRequestsTx(ctx, tx, sel, "all", actor, reason, now); err != nil {
				return outcome, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE service_identities SET enabled=?,updated_at=? WHERE id=?`, enabled, now.Unix(), id); err != nil {
			return outcome, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM service_identity_keys WHERE identity_id=?`, id); err != nil {
			return outcome, err
		}
	}
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_identity_keys(identity_id,public_key,created_at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, id, key, now.Unix()); err != nil {
			return outcome, err
		}
	}
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	metadata := map[string]any{"created": create, "enabled": enabled, "public_keys": sorted, "keys_added": outcome.KeysAdded, "revoked_grants": outcome.RevokedGrants, "denied_requests": len(outcome.Denied.Requests), "denied_releases": len(outcome.Denied.Releases)}
	if err := insertAuditTx(ctx, tx, now, "service_identity.registration_saved", actorType, actor, "service_identity", id, metadata); err != nil {
		return outcome, err
	}
	return outcome, tx.Commit()
}

// DeleteServiceIdentityAs removes a disabled service identity with no
// active grants or pending requests, and its keys. Settled grant and request
// history keeps its ID.
func (s *Store) DeleteServiceIdentityAs(ctx context.Context, id, actorType, actor, expectedETag string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	current, err := serviceIdentityTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if expectedETag != "" && current.ETag != expectedETag {
		return ErrServiceIdentityConflict
	}
	if current.Enabled {
		return ErrServiceIdentityActive
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM grants WHERE agent_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)) + (SELECT COUNT(*) FROM requests WHERE agent_id=? AND status='pending')`, id, now.Unix(), id).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrServiceIdentityActive
	}
	for _, statement := range []string{
		`DELETE FROM service_identity_keys WHERE identity_id=?`,
		`DELETE FROM service_identities WHERE id=?`,
	} {
		if _, err := tx.ExecContext(ctx, statement, id); err != nil {
			return err
		}
	}
	if err := insertAuditTx(ctx, tx, now, "service_identity.deleted", actorType, actor, "service_identity", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

// ServiceIdentityKeys returns every service identity with its keys, for
// the authority's verification cache.
func (s *Store) ServiceIdentityKeys(ctx context.Context) (map[string]ServiceIdentityRegistration, error) {
	items, err := s.ServiceIdentities(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string]ServiceIdentityRegistration, len(items))
	for _, item := range items {
		result[item.ID] = item
	}
	return result, nil
}

// IsServiceIdentityID reports whether id is in the reserved service namespace.
func IsServiceIdentityID(id string) bool { return strings.HasPrefix(id, "service.") }

// EnrollServiceIdentity is the store half of self-enrollment: service.<serviceID>
// is created enabled with exactly keys, or, when it exists, its key set is
// replaced. Replacing a key set that adds any key revokes the identity's live
// grants and denies its pending requests, so the new key starts with no access.
// A disabled identity stays disabled: enrollment never re-enables what an
// operator turned off.
func (s *Store) EnrollServiceIdentity(ctx context.Context, serviceID, id string, keys []string, now time.Time) (ServiceIdentityRegistration, ServiceIdentitySaveResult, bool, error) {
	var outcome ServiceIdentitySaveResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ServiceIdentityRegistration{}, outcome, false, err
	}
	defer tx.Rollback()
	var enabled, archived bool
	if err := tx.QueryRowContext(ctx, `SELECT enabled,archived_at IS NOT NULL FROM services WHERE id=?`, serviceID).Scan(&enabled, &archived); err != nil || !enabled || archived {
		return ServiceIdentityRegistration{}, outcome, false, ErrServiceNotEnrollable
	}
	current, err := serviceIdentityTx(ctx, tx, id)
	created := errors.Is(err, ErrNotFound)
	if err != nil && !created {
		return ServiceIdentityRegistration{}, outcome, false, err
	}
	actor := "service:" + serviceID
	if created {
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_identities(id,enabled,enrolled_by,created_at,updated_at) VALUES(?,1,?,?,?)`, id, EnrolledBySelf, now.Unix(), now.Unix()); err != nil {
			return ServiceIdentityRegistration{}, outcome, false, err
		}
		outcome.KeysAdded = true
	} else {
		for _, key := range keys {
			if !slices.Contains(current.PublicKeys, key) {
				outcome.KeysAdded = true
			}
		}
		unchanged := !outcome.KeysAdded && len(keys) == len(current.PublicKeys)
		if unchanged {
			return current, outcome, false, nil
		}
		if outcome.KeysAdded {
			sel := ManagementSelector{AgentID: id}
			reason := "service identity re-enrolled with a new key"
			if outcome.RevokedGrants, err = revokeGrantsTx(ctx, tx, sel, "service", actor, reason, now); err != nil {
				return ServiceIdentityRegistration{}, outcome, false, err
			}
			if outcome.Denied, err = denyRequestsTx(ctx, tx, sel, "all", actor, reason, now); err != nil {
				return ServiceIdentityRegistration{}, outcome, false, err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE service_identities SET updated_at=? WHERE id=?`, now.Unix(), id); err != nil {
			return ServiceIdentityRegistration{}, outcome, false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM service_identity_keys WHERE identity_id=?`, id); err != nil {
			return ServiceIdentityRegistration{}, outcome, false, err
		}
	}
	for _, key := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO service_identity_keys(identity_id,public_key,created_at) VALUES(?,?,?) ON CONFLICT DO NOTHING`, id, key, now.Unix()); err != nil {
			return ServiceIdentityRegistration{}, outcome, false, err
		}
	}
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	metadata := map[string]any{"created": created, "public_keys": sorted, "keys_added": outcome.KeysAdded, "revoked_grants": outcome.RevokedGrants, "denied_requests": len(outcome.Denied.Requests), "denied_releases": len(outcome.Denied.Releases)}
	if err := insertAuditTx(ctx, tx, now, "service_identity.enrolled", "service", actor, "service_identity", id, metadata); err != nil {
		return ServiceIdentityRegistration{}, outcome, false, err
	}
	saved, err := serviceIdentityTx(ctx, tx, id)
	if err != nil {
		return ServiceIdentityRegistration{}, outcome, false, err
	}
	return saved, outcome, created, tx.Commit()
}
