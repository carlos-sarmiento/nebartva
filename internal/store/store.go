package store

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound        = errors.New("not_found")
	ErrServiceDisabled = errors.New("service_disabled")
	ErrRequestSettled  = errors.New("request_settled")
	ErrRequestExpired  = errors.New("request_expired")
	ErrDecisionReplay  = errors.New("decision_replay")
)

type Store struct {
	db              *sql.DB
	registrationKey []byte
	agentMu         sync.RWMutex
	agents          map[string]identity.Agent
	excludedEvents  excludedEventSet
}

func Open(ctx context.Context, dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data directory: %w", err)
	}
	databasePath := filepath.Join(dataDir, "nebartva.db")
	db, err := sql.Open("sqlite", "file:"+databasePath+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	store := &Store{db: db, agents: map[string]identity.Agent{}}
	if err := store.migrate(ctx); err != nil {
		_ = db.Close()
		return nil, err
	}
	return store, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) migrate(ctx context.Context) error {
	var version int
	if err := s.db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return fmt.Errorf("read sqlite schema version: %w", err)
	}
	if version > 16 {
		return fmt.Errorf("sqlite schema version %d is newer than this binary", version)
	}
	const schema = `
CREATE TABLE IF NOT EXISTS registry_imports (kind TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS operator_registrations (kind TEXT NOT NULL, id TEXT NOT NULL, material TEXT NOT NULL, PRIMARY KEY(kind,id));
-- Approval feed readers. Only the SHA-256 hash of each credential is kept.
CREATE TABLE IF NOT EXISTS approval_readers (
  id TEXT PRIMARY KEY,
  token_hash TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  token_rotated_at INTEGER NOT NULL,
  description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS agents (
  id TEXT PRIMARY KEY,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_keys (
  id TEXT PRIMARY KEY,
  agent_id TEXT NOT NULL REFERENCES agents(id),
  public_key TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL,
  UNIQUE(agent_id, public_key)
);
CREATE TABLE IF NOT EXISTS services (
  id TEXT PRIMARY KEY,
  display_name TEXT NOT NULL,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  callback_origin TEXT NOT NULL,
  callback_token_hash TEXT NOT NULL,
  expose_session_id INTEGER NOT NULL DEFAULT 0 CHECK (expose_session_id IN (0,1)),
  expose_principal_on_denial INTEGER NOT NULL DEFAULT 0 CHECK (expose_principal_on_denial IN (0,1)),
  list_agents INTEGER NOT NULL DEFAULT 0 CHECK (list_agents IN (0,1)),
	callback_last_checked_at INTEGER,
	callback_last_success_at INTEGER,
	callback_last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS service_tokens (
  id TEXT PRIMARY KEY,
  service_id TEXT NOT NULL REFERENCES services(id),
  token_hash TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL CHECK (enabled IN (0,1)),
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY,
  duplicate_key TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  owner_kind TEXT NOT NULL DEFAULT 'agent' CHECK (owner_kind IN ('agent','service')),
  session_fingerprint TEXT NOT NULL,
  service_id TEXT NOT NULL REFERENCES services(id),
  origin TEXT NOT NULL CHECK (origin IN ('agent','service')),
  channel_adapter TEXT NOT NULL,
  channel_target TEXT NOT NULL,
  purpose TEXT NOT NULL,
  raw_type TEXT NOT NULL,
  raw_payload TEXT NOT NULL,
  requested_option TEXT NOT NULL,
  canonical_type TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  validation_snapshot TEXT NOT NULL,
  decision_nonce_hash TEXT NOT NULL,
  operator_nonce_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied','expired','cancelled')),
  notification_state TEXT NOT NULL CHECK (notification_state IN ('pending','delivered','failed','settled')),
	notification_attempts INTEGER NOT NULL DEFAULT 0,
	notification_last_attempt_at INTEGER,
  message_reference TEXT NOT NULL DEFAULT '',
  decided_by TEXT,
  decided_at INTEGER,
  selected_option TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS requests_one_pending_duplicate ON requests(duplicate_key) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS requests_pending_expiry ON requests(status, expires_at);
CREATE INDEX IF NOT EXISTS requests_created ON requests(created_at, id);
CREATE TABLE IF NOT EXISTS grants (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE REFERENCES requests(id),
  agent_id TEXT NOT NULL,
  owner_kind TEXT NOT NULL DEFAULT 'agent' CHECK (owner_kind IN ('agent','service')),
  session_fingerprint TEXT,
  service_id TEXT NOT NULL REFERENCES services(id),
  scope TEXT NOT NULL CHECK (scope IN ('session','agent')),
  canonical_type TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  display_snapshot TEXT NOT NULL,
  starts_at INTEGER NOT NULL,
  expires_at INTEGER,
  approver TEXT NOT NULL,
  revoked_at INTEGER,
  revoked_by TEXT,
  revoke_reason TEXT,
  last_used_at INTEGER,
  override_of TEXT NOT NULL DEFAULT '' CHECK (override_of IN ('','standing','finite'))
);
CREATE INDEX IF NOT EXISTS grants_authorize ON grants(service_id, agent_id, scope, canonical_type, canonical_payload, expires_at, revoked_at);
CREATE TABLE IF NOT EXISTS grant_release_requests (
  id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL REFERENCES grants(id),
  agent_id TEXT NOT NULL,
  owner_kind TEXT NOT NULL DEFAULT 'agent' CHECK (owner_kind IN ('agent','service')),
  service_id TEXT NOT NULL REFERENCES services(id),
  requested_by TEXT NOT NULL CHECK (requested_by IN ('agent','service')),
  decision_nonce_hash TEXT NOT NULL DEFAULT '',
  operator_nonce_hash TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK (status IN ('pending','approved','denied')),
  notification_state TEXT NOT NULL CHECK (notification_state IN ('pending','delivered','failed','settled')),
  notification_attempts INTEGER NOT NULL DEFAULT 0,
  notification_last_attempt_at INTEGER,
  message_reference TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  decided_by TEXT,
  decided_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS grant_release_requests_one_pending ON grant_release_requests(grant_id) WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS channel_notifications (
  id TEXT PRIMARY KEY,
  request_id TEXT NOT NULL REFERENCES requests(id),
  adapter TEXT NOT NULL,
  target TEXT NOT NULL,
  message_reference TEXT NOT NULL,
  state TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS authorization_events (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  service_id TEXT,
  agent_id TEXT,
  scope TEXT,
  session_fingerprint TEXT,
  capability_fingerprint TEXT,
  grant_id TEXT,
  decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
  reason TEXT NOT NULL,
  correlation_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS authorization_events_retention ON authorization_events(created_at, id);
CREATE INDEX IF NOT EXISTS authorization_events_agent_time ON authorization_events(agent_id, created_at, id);
CREATE INDEX IF NOT EXISTS authorization_events_service_time ON authorization_events(service_id, created_at, id);
CREATE TABLE IF NOT EXISTS request_attestation_replays (
  signer_id TEXT NOT NULL,
  jti TEXT NOT NULL,
  request_fingerprint TEXT NOT NULL,
  decision_snapshot TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  service_id TEXT NOT NULL DEFAULT '',
  PRIMARY KEY(signer_id,jti)
);
CREATE INDEX IF NOT EXISTS request_attestation_replays_expiry ON request_attestation_replays(expires_at,signer_id,jti);
CREATE TABLE IF NOT EXISTS audit_events (
  id TEXT PRIMARY KEY,
  created_at INTEGER NOT NULL,
  event_type TEXT NOT NULL,
  actor_type TEXT NOT NULL,
  actor_id TEXT NOT NULL,
  object_type TEXT NOT NULL,
  object_id TEXT NOT NULL,
  metadata TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS grant_revocation_notifications (
  id TEXT PRIMARY KEY,
  grant_id TEXT NOT NULL UNIQUE REFERENCES grants(id),
  service_id TEXT NOT NULL REFERENCES services(id),
  revoked_at INTEGER NOT NULL,
  reason TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','delivered','failed','abandoned','skipped')),
  attempts INTEGER NOT NULL DEFAULT 0,
  last_attempt_at INTEGER,
  last_error TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  settled_at INTEGER
);
CREATE INDEX IF NOT EXISTS grant_revocation_notifications_due ON grant_revocation_notifications(state, last_attempt_at, created_at);
CREATE TABLE IF NOT EXISTS maintenance_state (
  name TEXT PRIMARY KEY,
  last_success_at INTEGER,
  last_error TEXT NOT NULL DEFAULT ''
);`
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		return fmt.Errorf("migrate sqlite: %w", err)
	}
	if version < 5 {
		// Version 5 adds services.revocation_url to a pre-5 services table.
		// Fresh databases are created with callback_origin instead, and
		// version 11 removes both legacy URL columns again.
		var present, legacy int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='revocation_url'`).Scan(&present); err != nil {
			return fmt.Errorf("inspect sqlite services schema: %w", err)
		}
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='validation_url'`).Scan(&legacy); err != nil {
			return fmt.Errorf("inspect sqlite services schema: %w", err)
		}
		if present == 0 && legacy == 1 {
			if _, err := s.db.ExecContext(ctx, `ALTER TABLE services ADD COLUMN revocation_url TEXT NOT NULL DEFAULT ''`); err != nil {
				return fmt.Errorf("migrate sqlite services revocation_url: %w", err)
			}
		}
		if _, err := s.db.ExecContext(ctx, `PRAGMA user_version=5`); err != nil {
			return fmt.Errorf("record sqlite schema version: %w", err)
		}
	}
	if version < 6 {
		if err := s.migrateGrantLastUsed(ctx); err != nil {
			return err
		}
	}
	if version < 7 {
		if err := s.migrateGrantOverride(ctx); err != nil {
			return err
		}
	}
	if version < 8 {
		if err := s.migrateReplayService(ctx); err != nil {
			return err
		}
	}
	if version < 9 {
		if _, err := s.db.ExecContext(ctx, `PRAGMA user_version=9`); err != nil {
			return err
		}
	}
	if version < 10 {
		if err := s.migrateServiceLifecycle(ctx); err != nil {
			return err
		}
	}
	if version < 11 {
		if err := s.migrateCallbackOrigin(ctx, time.Now().UTC()); err != nil {
			return err
		}
	}
	if version < 12 {
		if err := s.migrateExposeSessionID(ctx); err != nil {
			return err
		}
	}
	if version < 13 {
		if err := s.migrateExposePrincipalOnDenial(ctx); err != nil {
			return err
		}
	}
	if version < 14 {
		if err := s.migrateListAgents(ctx); err != nil {
			return err
		}
	}
	if version < 15 {
		if err := s.migrateServiceIdentities(ctx); err != nil {
			return err
		}
	}
	if version < 16 {
		if err := s.migrateServiceIdentityOwners(ctx, migrationNow().UTC()); err != nil {
			return err
		}
	}
	if _, err := s.db.ExecContext(ctx, ownerIntegrityTriggers); err != nil {
		return fmt.Errorf("migrate sqlite owner triggers: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, policySchema); err != nil {
		return fmt.Errorf("migrate sqlite operator_policy: %w", err)
	}
	return s.migrateApprovalReaderDescription(ctx)
}

// migrateReplayService adds request_attestation_replays.service_id (schema
// 8): the service that consumed each attestation, which a relayed attestation
// must find for its inbound attestation. Existing rows keep an empty service
// and simply expire; they are never proof of consumption.
func (s *Store) migrateReplayService(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var present int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('request_attestation_replays') WHERE name='service_id'`).Scan(&present); err != nil {
		return fmt.Errorf("inspect sqlite replay schema: %w", err)
	}
	if present == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE request_attestation_replays ADD COLUMN service_id TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sqlite replay service_id: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=8`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// Version 6 adds grants.last_used_at. Existing grants are backfilled from the
// newest retained allow event, so history that is still on disk is not lost;
// grants with no retained allow event stay NULL ("never used" as far as
// Nebartva can still tell).
func (s *Store) migrateGrantLastUsed(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var present int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('grants') WHERE name='last_used_at'`).Scan(&present); err != nil {
		return fmt.Errorf("inspect sqlite grants schema: %w", err)
	}
	if present == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE grants ADD COLUMN last_used_at INTEGER`); err != nil {
			return fmt.Errorf("migrate sqlite grants last_used_at: %w", err)
		}
	}
	// One aggregate pass over the events, joined back by primary key. A
	// per-grant correlated subquery has no grant_id index to use and scans
	// the whole events table once per grant, which can stall startup.
	if _, err := tx.ExecContext(ctx, `UPDATE grants SET last_used_at=used.at FROM (SELECT grant_id,MAX(created_at) AS at FROM authorization_events WHERE decision='allow' AND grant_id IS NOT NULL GROUP BY grant_id) AS used WHERE used.grant_id=grants.id AND grants.last_used_at IS NULL`); err != nil {
		return fmt.Errorf("backfill sqlite grants last_used_at: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=6`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// migrateGrantOverride adds grants.override_of (schema 7), recording whether
// an operator standing override replaced a standing ('standing') or
// time-limited ('finite') request. Fresh databases already have the column.
func (s *Store) migrateGrantOverride(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var present int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('grants') WHERE name='override_of'`).Scan(&present); err != nil {
		return fmt.Errorf("inspect sqlite grants schema: %w", err)
	}
	if present == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE grants ADD COLUMN override_of TEXT NOT NULL DEFAULT '' CHECK (override_of IN ('','standing','finite'))`); err != nil {
			return fmt.Errorf("migrate sqlite grants override_of: %w", err)
		}
	}
	// Backfill only the unambiguous case. Service approval options always
	// carry a non-empty label, so a label-less standing selection on a
	// request that asked for finite access can only be an operator standing
	// override. Overrides of standing requests are indistinguishable from
	// ordinary approvals and stay unmarked.
	if _, err := tx.ExecContext(ctx, `UPDATE grants SET override_of='finite' WHERE override_of='' AND scope='agent' AND expires_at IS NULL AND request_id IN (SELECT id FROM requests WHERE selected_option IS NOT NULL AND json_extract(requested_option,'$.standing')=0 AND json_extract(selected_option,'$.standing')=1 AND json_extract(selected_option,'$.scope')='agent' AND COALESCE(json_extract(selected_option,'$.label'),'')='')`); err != nil {
		return fmt.Errorf("backfill sqlite grants override_of: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=7`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// grantUseResolution bounds last_used_at write amplification: a grant used
// continuously is rewritten at most once per interval. Idle filtering is
// measured in days, so minute precision is ample.
const grantUseResolution = time.Minute

// recordGrantUse stamps a grant as used by an allowed authorization. It is
// independent of authorization-event exclusion: services that opt out of
// event rows still keep accurate last-use times.
func recordGrantUse(ctx context.Context, exec interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, grantID string, now time.Time) error {
	if grantID == "" {
		return nil
	}
	_, err := exec.ExecContext(ctx, `UPDATE grants SET last_used_at=? WHERE id=? AND (last_used_at IS NULL OR last_used_at<=? OR last_used_at>?)`, now.Unix(), grantID, now.Add(-grantUseResolution).Unix(), now.Unix())
	return err
}

func (s *Store) Bootstrap(ctx context.Context, cfg *config.Config, now time.Time) error {
	// Initialized before serving requests; domain-separated from session fingerprints.
	s.registrationKey = nil
	if len(cfg.FingerprintKey()) >= 32 {
		mac := hmac.New(sha256.New, cfg.FingerprintKey())
		mac.Write([]byte("nebartva.operator-registrations.v1"))
		s.registrationKey = mac.Sum(nil)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Legacy agents are imported once for the whole registry. After that even
	// deletion is authoritative: stale YAML must never recreate an agent.
	merged := *cfg
	var agentsImported bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM registry_imports WHERE kind='agent')`).Scan(&agentsImported); err != nil {
		return err
	}
	merged.Agents = nil
	if !agentsImported {
		merged.Agents = append([]config.AgentConfig(nil), cfg.Agents...)
		// Older databases already hold public keys, so recover registrations
		// even when their legacy YAML has already been removed. Issuer rows
		// are keyless and are deliberately excluded.
		rows, err := tx.QueryContext(ctx, `SELECT a.id,a.enabled,k.public_key FROM agents a JOIN agent_keys k ON k.agent_id=a.id AND k.enabled=1 ORDER BY a.id,k.id`)
		if err != nil {
			return err
		}
		legacy := map[string]*config.AgentConfig{}
		for rows.Next() {
			var id, key string
			var enabled bool
			if err := rows.Scan(&id, &enabled, &key); err != nil {
				rows.Close()
				return err
			}
			if legacy[id] == nil {
				legacy[id] = &config.AgentConfig{ID: id, Enabled: enabled}
			}
			legacy[id].PublicKeys = append(legacy[id].PublicKeys, key)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for id, item := range legacy {
			found := false
			for _, configured := range merged.Agents {
				if configured.ID == id {
					found = true
				}
			}
			if !found {
				merged.Agents = append(merged.Agents, *item)
			}
		}
	}
	var servicesImported bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM registry_imports WHERE kind='service')`).Scan(&servicesImported); err != nil {
		return err
	}
	merged.Services = nil
	if !servicesImported {
		merged.Services = append([]config.ServiceConfig(nil), cfg.Services...)
	}
	durableServices := map[string]bool{}
	durableAgents := map[string]bool{}
	var legacyServiceMaterial []config.ServiceConfig
	rows, err := tx.QueryContext(ctx, `SELECT kind,id,material FROM operator_registrations`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var kind, id, material string
		if err := rows.Scan(&kind, &id, &material); err != nil {
			rows.Close()
			return err
		}
		if kind == "agent" {
			durableAgents[id] = true
			var item config.AgentConfig
			if err := s.decodeMaterial(kind, id, material, &item); err != nil {
				rows.Close()
				return err
			}
			found := false
			for i := range merged.Agents {
				if merged.Agents[i].ID == item.ID {
					merged.Agents[i] = item
					found = true
				}
			}
			if !found {
				merged.Agents = append(merged.Agents, item)
			}
		} else {
			durableServices[id] = true
			item, legacy, err := s.decodeServiceMaterial(id, material)
			if err != nil {
				rows.Close()
				return err
			}
			if legacy {
				legacyServiceMaterial = append(legacyServiceMaterial, item)
			}
			found := false
			for i := range merged.Services {
				if merged.Services[i].ID == item.ID {
					merged.Services[i] = item
					found = true
				}
			}
			if !found {
				merged.Services = append(merged.Services, item)
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	// Material sealed before schema 11 carried full callback URLs. It was
	// upgraded to a callback origin while decoding; reseal it in this
	// transaction so stored material converges on the current shape.
	for _, item := range legacyServiceMaterial {
		if err := s.sealMaterialTx(ctx, tx, "service", item.ID, item); err != nil {
			return err
		}
	}
	cfg = &merged
	// The stored operator policy replaces the YAML signers, issuers,
	// approvers, audit exclusions, agent-scope switch and request limits, so
	// stale YAML can neither fail these checks nor take effect.
	policy, _, policyStored, err := policyTx(ctx, tx)
	if err != nil {
		return err
	}
	if policyStored {
		if cfg, err = cfg.ApplyPolicy(policy); err != nil {
			return err
		}
	}
	if err := cfg.ValidateAgentReferences(cfg.Agents); err != nil {
		return err
	}
	if err := cfg.ValidateServiceReferences(cfg.Services); err != nil {
		return err
	}
	// Durable registrations take precedence over YAML. Validate before any
	// startup writes so a collision cannot expose the read key as a service key.
	if err := cfg.ValidateApprovalReaderServiceCredentials(cfg.Services); err != nil {
		return err
	}
	unix := now.Unix()
	configuredTokenOwners := map[string]string{}
	for _, service := range cfg.Services {
		for _, token := range service.ServiceTokens {
			hash := tokenHash(token.Value())
			if owner, exists := configuredTokenOwners[hash]; exists && owner != service.ID {
				return errors.New("service token assigned to multiple services")
			}
			configuredTokenOwners[hash] = service.ID
		}
	}
	for hash, owner := range configuredTokenOwners {
		var storedOwner string
		err := tx.QueryRowContext(ctx, `SELECT service_id FROM service_tokens WHERE token_hash=?`, hash).Scan(&storedOwner)
		if err == nil && storedOwner != owner {
			return errors.New("service token ownership conflict")
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	oldAgents, err := activeSets(ctx, tx, `SELECT agent_id,public_key FROM agent_keys WHERE enabled=1`)
	if err != nil {
		return err
	}
	oldServiceTokens, err := activeSets(ctx, tx, `SELECT service_id,token_hash FROM service_tokens WHERE enabled=1`)
	if err != nil {
		return err
	}
	oldServices := map[string]string{}
	rows, err = tx.QueryContext(ctx, `SELECT id,callback_token_hash FROM services`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, callbackHash string
		if err := rows.Scan(&id, &callbackHash); err != nil {
			rows.Close()
			return err
		}
		oldServices[id] = callbackHash
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	materialServices := map[string]bool{}
	for _, item := range cfg.Services {
		materialServices[item.ID] = true
	}
	for id := range oldServices {
		if !materialServices[id] {
			return fmt.Errorf("service %q requires legacy configuration to migrate callback material", id)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agent_keys SET enabled=0`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE service_tokens SET enabled=0`); err != nil {
		return err
	}
	for _, agent := range cfg.Agents {
		if !durableAgents[agent.ID] {
			if err := s.saveMaterialAs(ctx, tx, "agent", agent.ID, agent, "configuration", "startup", now); err != nil {
				return err
			}
		}
		_, agentExisted := oldAgents[agent.ID]
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents(id,enabled,created_at,updated_at) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at`, agent.ID, agent.Enabled, unix, unix); err != nil {
			return fmt.Errorf("bootstrap agent %s: %w", agent.ID, err)
		}
		for _, key := range agent.PublicKeys {
			if _, err := tx.ExecContext(ctx, `INSERT INTO agent_keys(id,agent_id,public_key,enabled,created_at) VALUES(?,?,?,?,?) ON CONFLICT(agent_id,public_key) DO UPDATE SET enabled=1`, newID(), agent.ID, key, true, unix); err != nil {
				return fmt.Errorf("bootstrap agent key %s: %w", agent.ID, err)
			}
		}
		newKeys := map[string]bool{}
		for _, key := range agent.PublicKeys {
			newKeys[key] = true
		}
		if !agentExisted {
			if err := insertAuditTx(ctx, tx, now, "agent.registered", "configuration", "startup", "agent", agent.ID, map[string]any{"active_key_count": len(newKeys)}); err != nil {
				return err
			}
		} else if !equalSet(oldAgents[agent.ID], newKeys) {
			if err := insertAuditTx(ctx, tx, now, "agent.keys_rotated", "configuration", "startup", "agent", agent.ID, map[string]any{"active_key_count": len(newKeys)}); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO registry_imports(kind) VALUES('agent'),('service')`); err != nil {
		return err
	}
	for _, service := range cfg.Services {
		if !durableServices[service.ID] {
			if err := s.saveMaterialAs(ctx, tx, "service", service.ID, service, "configuration", "startup", now); err != nil {
				return err
			}
		}
		callbackHash := tokenHash(service.ValidationCallbackToken.Value())
		if !config.ValidCallbackOrigin(service.CallbackOrigin) {
			return fmt.Errorf("bootstrap service %s: callback origin is not a canonical HTTPS origin", service.ID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO services(id,display_name,enabled,callback_origin,callback_token_hash,expose_session_id,expose_principal_on_denial,list_agents,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name,callback_origin=excluded.callback_origin,callback_token_hash=excluded.callback_token_hash,expose_session_id=excluded.expose_session_id,expose_principal_on_denial=excluded.expose_principal_on_denial,list_agents=excluded.list_agents,updated_at=excluded.updated_at`, service.ID, service.DisplayName, service.Enabled, service.CallbackOrigin, callbackHash, service.ExposeSessionID, service.ExposePrincipalOnDenial, service.ListAgents, unix, unix); err != nil {
			return fmt.Errorf("bootstrap service %s: %w", service.ID, err)
		}
		var archived bool
		if err := tx.QueryRowContext(ctx, `SELECT archived_at IS NOT NULL FROM services WHERE id=?`, service.ID).Scan(&archived); err != nil {
			return err
		}
		for _, token := range service.ServiceTokens {
			if archived {
				continue
			}
			hash := tokenHash(token.Value())
			result, err := tx.ExecContext(ctx, `INSERT INTO service_tokens(id,service_id,token_hash,enabled,created_at) VALUES(?,?,?,?,?) ON CONFLICT(token_hash) DO UPDATE SET enabled=1 WHERE service_tokens.service_id=excluded.service_id`, newID(), service.ID, hash, true, unix)
			if err != nil {
				return fmt.Errorf("bootstrap service token %s: %w", service.ID, err)
			}
			if count, err := result.RowsAffected(); err != nil || count != 1 {
				return fmt.Errorf("bootstrap service token %s: ownership conflict", service.ID)
			}
		}
		newTokens := map[string]bool{}
		for _, token := range service.ServiceTokens {
			if archived {
				continue
			}
			newTokens[tokenHash(token.Value())] = true
		}
		oldCallbackHash, existed := oldServices[service.ID]
		if !existed {
			if err := insertAuditTx(ctx, tx, now, "service.registered", "configuration", "startup", "service", service.ID, map[string]any{"active_token_count": len(newTokens)}); err != nil {
				return err
			}
		} else {
			if oldCallbackHash != callbackHash {
				if err := insertAuditTx(ctx, tx, now, "service.callback_token_rotated", "configuration", "startup", "service", service.ID, map[string]any{}); err != nil {
					return err
				}
			}
			if !equalSet(oldServiceTokens[service.ID], newTokens) {
				if err := insertAuditTx(ctx, tx, now, "service.token_set_changed", "configuration", "startup", "service", service.ID, map[string]any{"active_token_count": len(newTokens)}); err != nil {
					return err
				}
			}
		}
	}
	if !policyStored {
		document, err := json.Marshal(cfg.Policy())
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO operator_policy(id,document,revision,updated_at) VALUES(1,?,1,?)`, string(document), unix); err != nil {
			return err
		}
		if err := insertAuditTx(ctx, tx, now, "policy.imported", "configuration", "startup", "policy", "operator", map[string]any{}); err != nil {
			return err
		}
	}
	// Readers import after services so a reader credential that collides
	// with a service or callback credential fails startup before commit.
	if err := importApprovalReadersTx(ctx, tx, cfg.ApprovalReaders, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.setExcludedEvents(cfg.Audit.ExcludedEventServices)
	return s.refreshAgents(ctx)
}

func (s *Store) refreshAgents(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT a.id,a.enabled,k.public_key FROM agents a LEFT JOIN agent_keys k ON k.agent_id=a.id AND k.enabled=1 ORDER BY a.id,k.id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	agents := map[string]identity.Agent{}
	for rows.Next() {
		var id string
		var enabled bool
		var encoded sql.NullString
		if err := rows.Scan(&id, &enabled, &encoded); err != nil {
			return err
		}
		agent := agents[id]
		agent.Enabled = enabled
		if encoded.Valid {
			key, err := signingkey.Parse(encoded.String)
			if err != nil {
				return fmt.Errorf("invalid stored public key for %s", id)
			}
			agent.Keys = append(agent.Keys, key)
		}
		agents[id] = agent
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.agentMu.Lock()
	s.agents = agents
	s.agentMu.Unlock()
	return nil
}

func (s *Store) LookupAgent(agentID string) (identity.Agent, bool) {
	s.agentMu.RLock()
	defer s.agentMu.RUnlock()
	agent, ok := s.agents[agentID]
	return agent, ok
}

func (s *Store) LookupAgentKeys(agentID string) (bool, []crypto.PublicKey, bool) {
	agent, ok := s.LookupAgent(agentID)
	return agent.Enabled, agent.Keys, ok
}

func (s *Store) AuthenticateService(ctx context.Context, token string) (domain.Service, error) {
	if token == "" || len(token) > 4096 || strings.ContainsAny(token, "\r\n") {
		return domain.Service{}, ErrNotFound
	}
	row := s.db.QueryRowContext(ctx, `SELECT s.id,s.display_name,s.enabled,s.callback_origin,s.expose_session_id,s.expose_principal_on_denial,s.list_agents FROM service_tokens t JOIN services s ON s.id=t.service_id WHERE t.token_hash=? AND t.enabled=1`, tokenHash(token))
	var service domain.Service
	if err := row.Scan(&service.ID, &service.DisplayName, &service.Enabled, &service.CallbackOrigin, &service.ExposeSessionID, &service.ExposePrincipalOnDenial, &service.ListAgents); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Service{}, ErrNotFound
		}
		return domain.Service{}, err
	}
	if !service.Enabled {
		return domain.Service{}, ErrServiceDisabled
	}
	return service, nil
}

func (s *Store) Service(ctx context.Context, id string) (domain.Service, error) {
	row := s.db.QueryRowContext(ctx, `SELECT id,display_name,enabled,callback_origin,expose_session_id,expose_principal_on_denial,list_agents FROM services WHERE id=?`, id)
	var service domain.Service
	if err := row.Scan(&service.ID, &service.DisplayName, &service.Enabled, &service.CallbackOrigin, &service.ExposeSessionID, &service.ExposePrincipalOnDenial, &service.ListAgents); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Service{}, ErrNotFound
		}
		return domain.Service{}, err
	}
	if !service.Enabled {
		return domain.Service{}, ErrServiceDisabled
	}
	return service, nil
}

type AgentService struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	Enabled     bool   `json:"enabled"`
}

// AgentListEntry is one registered agent as GET /v1/agents reports it.
type AgentListEntry struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

// AgentList returns every registered agent ordered by ID, disabled agents
// included, for a service whose registration sets list_agents. Only ordinary
// agents appear: principal-issuer agent IDs contain a dot, and those
// principals are not registrations. This is the same set the operator
// snapshot lists as agents.
func (s *Store) AgentList(ctx context.Context) ([]AgentListEntry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,enabled FROM agents WHERE instr(id,'.')=0 ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	agents := []AgentListEntry{}
	for rows.Next() {
		var agent AgentListEntry
		if err := rows.Scan(&agent.ID, &agent.Enabled); err != nil {
			return nil, err
		}
		agents = append(agents, agent)
	}
	return agents, rows.Err()
}

func (s *Store) ListAgentServices(ctx context.Context) ([]AgentService, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,display_name,enabled FROM services ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	services := []AgentService{}
	for rows.Next() {
		var service AgentService
		if err := rows.Scan(&service.ID, &service.DisplayName, &service.Enabled); err != nil {
			return nil, err
		}
		services = append(services, service)
	}
	return services, rows.Err()
}

type CreateRequestParams struct {
	Principal        identity.Principal
	Service          domain.Service
	Origin           string
	Channel          domain.Channel
	Input            domain.GrantRequestInput
	RawPayload       []byte
	Requested        domain.Option
	CanonicalPayload []byte
	Validation       domain.ValidationResponse
	DecisionNonce    string
	Now              time.Time
	ExpiresAt        *time.Time
	LifetimeSeconds  int64
	// IssuedPrincipal marks a principal-issuer agent ID. It has no agent
	// registration, so CreateRequest records a keyless row for it to own the
	// request and its grants.
	IssuedPrincipal bool
	// OwnerKind is "agent" (default) or "service" for a service identity.
	OwnerKind string
}

func (s *Store) CreateRequest(ctx context.Context, params CreateRequestParams) (domain.Request, bool, error) {
	if params.LifetimeSeconds < 0 {
		return domain.Request{}, false, errors.New("request_lifetime_invalid")
	}
	requestedJSON, _ := json.Marshal(params.Requested)
	validationJSON, _ := json.Marshal(params.Validation)
	duplicate := duplicateKey(params)
	requestID := newID()
	expiresUnix := int64(0)
	if params.ExpiresAt != nil {
		// Persist in whole seconds, floored conservatively, and clamped to the
		// configured lifetime so the store invariant (effective deadline is the
		// tighter of the caller bound and the configured bound) holds even when
		// CreateRequest is called directly. A value that is not strictly in the
		// future after flooring is rejected so no grant can run past the bound.
		expiresUnix = params.ExpiresAt.Truncate(time.Second).Unix()
		if params.LifetimeSeconds > 0 {
			// Integer-second configured bound, floored to the current whole
			// second, saturated to the store maximum on overflow so an absurd
			// configured lifetime cannot wrap negative and clamp a valid caller
			// deadline into the past. Mirrors the no-caller branch below.
			nowUnix := params.Now.Truncate(time.Second).Unix()
			var configured int64
			if nowUnix > int64(^uint64(0)>>1)-params.LifetimeSeconds {
				configured = int64(^uint64(0) >> 1)
			} else {
				configured = nowUnix + params.LifetimeSeconds
			}
			if expiresUnix > configured {
				expiresUnix = configured
			}
		}
		if !time.Unix(expiresUnix, 0).UTC().After(params.Now) {
			return domain.Request{}, false, errors.New("request_deadline_invalid")
		}
	} else if params.LifetimeSeconds > 0 {
		expiresUnix = params.Now.Unix() + params.LifetimeSeconds
		if expiresUnix < params.Now.Unix() {
			expiresUnix = int64(^uint64(0) >> 1)
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Request{}, false, err
	}
	defer tx.Rollback()
	if err := serviceAvailableTx(ctx, tx, params.Service.ID); err != nil {
		return domain.Request{}, false, err
	}
	if params.IssuedPrincipal {
		// Keyless: the agent registry never verifies issuer-shaped IDs, so the
		// row only satisfies the requests and grants foreign keys.
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents(id,enabled,created_at,updated_at) VALUES(?,1,?,?) ON CONFLICT(id) DO NOTHING`, params.Principal.AgentID, params.Now.Unix(), params.Now.Unix()); err != nil {
			return domain.Request{}, false, err
		}
	}
	_, _ = tx.ExecContext(ctx, `UPDATE requests SET status='expired',notification_state='settled' WHERE duplicate_key=? AND status='pending' AND expires_at>0 AND expires_at<=?`, duplicate, params.Now.Unix())
	ownerKind := params.OwnerKind
	if ownerKind == "" {
		ownerKind = OwnerAgent
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO requests(id,duplicate_key,agent_id,owner_kind,session_fingerprint,service_id,origin,channel_adapter,channel_target,purpose,raw_type,raw_payload,requested_option,canonical_type,canonical_payload,validation_snapshot,decision_nonce_hash,status,notification_state,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?)`,
		requestID, duplicate, params.Principal.AgentID, ownerKind, params.Principal.SessionFingerprint, params.Service.ID, params.Origin,
		params.Channel.Adapter, params.Channel.Target, params.Input.Purpose, params.Input.Type, string(params.RawPayload), string(requestedJSON),
		params.Validation.CanonicalType, string(params.CanonicalPayload), string(validationJSON), tokenHash(params.DecisionNonce), "pending", params.Now.Unix(), expiresUnix)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE constraint failed: requests.duplicate_key") {
			_ = tx.Rollback()
			existing, getErr := s.PendingRequestByDuplicate(ctx, duplicate)
			if getErr != nil {
				return existing, true, getErr
			}
			// A retry may only tighten a still-pending duplicate, never extend it:
			// the effective deadline stays min(existing, incoming). An omitted or
			// longer incoming deadline leaves the existing bound untouched. The update
			// is atomic (min) and errors propagate so a failure never returns a stale,
			// looser bound as success.
			if params.ExpiresAt != nil {
				if _, err := s.tightenPendingDuplicate(ctx, existing.ID, expiresUnix); err != nil {
					return existing, true, err
				}
				// A concurrent earlier tighten may leave the WHERE clause matching no
				// rows even though the stored bound is now tighter than the pre-read
				// existing, so always re-read the true effective bound after success.
				reloaded, err := s.Request(ctx, existing.ID)
				if err != nil {
					return existing, true, err
				}
				existing = reloaded
			}
			return existing, true, nil
		}
		return domain.Request{}, false, err
	}
	metadata, _ := json.Marshal(map[string]any{"service_id": params.Service.ID})
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(id,created_at,event_type,actor_type,actor_id,object_type,object_id,metadata) VALUES(?,?,?,?,?,?,?,?)`, newID(), params.Now.Unix(), "request.created", params.Origin, params.Principal.AgentID, "request", requestID, string(metadata)); err != nil {
		return domain.Request{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return domain.Request{}, false, err
	}
	request, err := s.Request(ctx, requestID)
	return request, false, err
}

func (s *Store) PendingRequestByDuplicate(ctx context.Context, duplicate string) (domain.Request, error) {
	row := s.db.QueryRowContext(ctx, requestSelect+` WHERE r.duplicate_key=? AND r.status='pending'`, duplicate)
	return scanRequest(row)
}

// tightenPendingDuplicate shortens a still-pending request's deadline to
// targetUnix when that instant is strictly earlier than the stored bound. The
// WHERE clause carries the min() guarantee, so a longer incoming deadline never
// extends the existing pending window; a stored 0 (no configured pending
// window) is also tightened, since any finite bound is shorter than unbounded.
// It reports whether the deadline changed and propagates DB errors so a
// transient failure is never mistaken for a successful tighten.
func (s *Store) tightenPendingDuplicate(ctx context.Context, requestID string, targetUnix int64) (bool, error) {
	result, err := s.db.ExecContext(ctx, `UPDATE requests SET expires_at=? WHERE id=? AND status='pending' AND (expires_at=0 OR expires_at>?)`, targetUnix, requestID, targetUnix)
	if err != nil {
		return false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, err
	}
	return count > 0, nil
}

func (s *Store) Request(ctx context.Context, id string) (domain.Request, error) {
	row := s.db.QueryRowContext(ctx, requestSelect+` WHERE r.id=?`, id)
	return scanRequest(row)
}

const requestSelect = `SELECT r.id,r.agent_id,r.owner_kind,r.session_fingerprint,r.service_id,s.display_name,r.origin,r.channel_adapter,r.channel_target,r.purpose,r.raw_type,r.raw_payload,r.requested_option,r.canonical_type,r.canonical_payload,r.validation_snapshot,r.status,r.notification_state,r.message_reference,r.created_at,r.expires_at FROM requests r JOIN services s ON s.id=r.service_id`

type rowScanner interface{ Scan(...any) error }

func scanRequest(row rowScanner) (domain.Request, error) {
	var request domain.Request
	var rawPayload, requested, canonicalPayload, validation string
	var createdAt, expiresAt int64
	if err := row.Scan(&request.ID, &request.AgentID, &request.OwnerKind, &request.SessionFingerprint, &request.ServiceID, &request.ServiceDisplayName, &request.Origin, &request.Channel.Adapter, &request.Channel.Target, &request.Purpose, &request.RawType, &rawPayload, &requested, &request.CanonicalType, &canonicalPayload, &validation, &request.Status, &request.NotificationState, &request.MessageReference, &createdAt, &expiresAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.Request{}, ErrNotFound
		}
		return domain.Request{}, err
	}
	request.RawPayload = json.RawMessage(rawPayload)
	request.CanonicalPayload = json.RawMessage(canonicalPayload)
	request.CreatedAt = time.Unix(createdAt, 0).UTC()
	if expiresAt > 0 {
		value := time.Unix(expiresAt, 0).UTC()
		request.ExpiresAt = &value
	}
	if err := json.Unmarshal([]byte(requested), &request.Requested); err != nil {
		return domain.Request{}, err
	}
	if err := json.Unmarshal([]byte(validation), &request.Validation); err != nil {
		return domain.Request{}, err
	}
	return request, nil
}

func (s *Store) MarkNotification(ctx context.Context, requestID, state, messageReference string, now time.Time) error {
	if state != "delivered" && state != "failed" {
		return errors.New("notification_state_invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE requests SET notification_state=?,message_reference=?,notification_attempts=notification_attempts+1,notification_last_attempt_at=? WHERE id=? AND status='pending'`, state, messageReference, now.Unix(), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	var adapter, target string
	if err := tx.QueryRowContext(ctx, `SELECT channel_adapter,channel_target FROM requests WHERE id=?`, requestID).Scan(&adapter, &target); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO channel_notifications(id,request_id,adapter,target,message_reference,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)`, newID(), requestID, adapter, target, messageReference, state, now.Unix(), now.Unix()); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "request.notification_"+state, "system", "channel-delivery", "request", requestID, map[string]any{"adapter": adapter}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) PendingNotifications(ctx context.Context, now time.Time, retryAfter time.Duration, limit int) ([]domain.Request, error) {
	rows, err := s.db.QueryContext(ctx, requestSelect+` WHERE r.status='pending' AND (r.expires_at=0 OR r.expires_at>?) AND r.notification_state IN ('pending','failed') AND (r.notification_last_attempt_at IS NULL OR r.notification_last_attempt_at<=?) ORDER BY r.created_at,r.id LIMIT ?`, now.Unix(), now.Add(-retryAfter).Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requests := make([]domain.Request, 0)
	for rows.Next() {
		request, err := scanRequest(rows)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

func (s *Store) RecordCallbackResult(ctx context.Context, serviceID, agentID, category string, healthy bool, now time.Time) error {
	lastSuccess := any(nil)
	lastError := bounded(category, 64)
	if healthy {
		lastSuccess = now.Unix()
		lastError = ""
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE services SET callback_last_checked_at=?,callback_last_success_at=COALESCE(?,callback_last_success_at),callback_last_error=? WHERE id=?`, now.Unix(), lastSuccess, lastError, serviceID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	metadata := map[string]any{"healthy": healthy}
	if category != "" {
		metadata["result"] = bounded(category, 64)
	}
	if err := insertAuditTx(ctx, tx, now, "service.validation_checked", "agent", agentID, "service", serviceID, metadata); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SetDecisionNonce(ctx context.Context, requestID, nonce string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE requests SET decision_nonce_hash=? WHERE id=? AND status='pending'`, tokenHash(nonce), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) Decide(ctx context.Context, requestID, nonce, actor string, selected domain.Option, approve bool, now time.Time) (domain.Request, *domain.Grant, error) {
	return s.decide(ctx, requestID, nonce, "decision_nonce_hash", actor, selected, approve, now)
}

func (s *Store) DecideOperator(ctx context.Context, requestID, nonce, actor string, selected domain.Option, approve, standingOverride bool, now time.Time) (domain.Request, *domain.Grant, error) {
	return s.decideWithOverride(ctx, requestID, nonce, "operator_nonce_hash", actor, selected, approve, standingOverride, now)
}

func (s *Store) decide(ctx context.Context, requestID, nonce, nonceColumn, actor string, selected domain.Option, approve bool, now time.Time) (domain.Request, *domain.Grant, error) {
	return s.decideWithOverride(ctx, requestID, nonce, nonceColumn, actor, selected, approve, false, now)
}

func (s *Store) decideWithOverride(ctx context.Context, requestID, nonce, nonceColumn, actor string, selected domain.Option, approve, standingOverride bool, now time.Time) (domain.Request, *domain.Grant, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return domain.Request{}, nil, err
	}
	defer tx.Rollback()
	row := tx.QueryRowContext(ctx, requestSelect+` WHERE r.id=?`, requestID)
	request, err := scanRequest(row)
	if err != nil {
		return domain.Request{}, nil, err
	}
	if request.Status != "pending" {
		return request, nil, ErrRequestSettled
	}
	if request.ExpiresAt != nil && !now.Before(*request.ExpiresAt) {
		_, _ = tx.ExecContext(ctx, `UPDATE requests SET status='expired',notification_state='settled' WHERE id=? AND status='pending'`, requestID)
		if err := insertAuditTx(ctx, tx, now, "request.expired", "system", "decision-boundary", "request", requestID, map[string]any{}); err != nil {
			return request, nil, err
		}
		if err := tx.Commit(); err != nil {
			return request, nil, err
		}
		return request, nil, ErrRequestExpired
	}
	var expectedHash string
	if nonceColumn != "decision_nonce_hash" && nonceColumn != "operator_nonce_hash" {
		return request, nil, ErrDecisionReplay
	}
	if err := tx.QueryRowContext(ctx, `SELECT `+nonceColumn+` FROM requests WHERE id=?`, requestID).Scan(&expectedHash); err != nil {
		return request, nil, err
	}
	if tokenHash(nonce) != expectedHash {
		return request, nil, ErrDecisionReplay
	}
	if approve {
		if err := serviceAvailableTx(ctx, tx, request.ServiceID); err != nil {
			return request, nil, err
		}
	}
	operatorStanding := nonceColumn == "operator_nonce_hash" && standingOverride && selected == (domain.Option{Scope: domain.ScopeAgent, Standing: true})
	if approve && (selected.Validate() != nil || (!operatorStanding && !optionAllowed(request.Validation, selected))) {
		return request, nil, errors.New("approval_option_invalid")
	}
	// A service identity holds standing agent-scoped grants only, whatever
	// the resource service offered.
	if approve && request.OwnerKind == OwnerService && (!selected.Standing || selected.Scope != domain.ScopeAgent) {
		return request, nil, ErrServiceIdentityStandingOnly
	}
	selectedJSON, _ := json.Marshal(selected)
	status := "denied"
	if approve {
		status = "approved"
	}
	result, err := tx.ExecContext(ctx, `UPDATE requests SET status=?,notification_state='settled',decided_by=?,decided_at=?,selected_option=?,decision_nonce_hash=? WHERE id=? AND status='pending'`, status, actor, now.Unix(), string(selectedJSON), tokenHash(newID()), requestID)
	if err != nil {
		return request, nil, err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return request, nil, ErrRequestSettled
	}
	var grant *domain.Grant
	if approve {
		created := domain.Grant{
			ID: newID(), RequestID: request.ID, AgentID: request.AgentID, ServiceID: request.ServiceID,
			Scope: selected.Scope, CanonicalType: request.CanonicalType, CanonicalPayload: request.CanonicalPayload,
			Display: request.Validation.Display, StartsAt: now, Approver: actor,
		}
		if selected.Scope == domain.ScopeSession {
			created.SessionFingerprint = request.SessionFingerprint
		}
		if !selected.Standing && selected.TTLSeconds != nil {
			expires := now.Add(time.Duration(*selected.TTLSeconds) * time.Second)
			created.ExpiresAt = &expires
		}
		displayJSON, _ := json.Marshal(created.Display)
		var expiry any
		if created.ExpiresAt != nil {
			expiry = created.ExpiresAt.Unix()
		}
		// Record what an operator standing override replaced, so later checks
		// can report an override of a time-limited request as a rolling lease
		// without re-deriving it from the request history.
		overrideOf := ""
		if operatorStanding {
			overrideOf = "finite"
			if request.Requested.Standing {
				overrideOf = "standing"
			}
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO grants(id,request_id,agent_id,owner_kind,session_fingerprint,service_id,scope,canonical_type,canonical_payload,display_snapshot,starts_at,expires_at,approver,override_of) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, created.ID, created.RequestID, created.AgentID, request.OwnerKind, nullableString(created.SessionFingerprint), created.ServiceID, created.Scope, created.CanonicalType, string(created.CanonicalPayload), string(displayJSON), created.StartsAt.Unix(), expiry, created.Approver, overrideOf); err != nil {
			return request, nil, err
		}
		grant = &created
	}
	objectID := request.ID
	if grant != nil {
		objectID = grant.ID
	}
	if err := insertAuditTx(ctx, tx, now, "request."+status, "human", actor, "request", objectID, map[string]any{"status": status, "service_id": request.ServiceID}); err != nil {
		return request, nil, err
	}
	if err := tx.Commit(); err != nil {
		return request, nil, err
	}
	request.Status = status
	request.NotificationState = "settled"
	return request, grant, nil
}

func (s *Store) IssueOperatorNonce(ctx context.Context, requestID, nonce string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE requests SET operator_nonce_hash=? WHERE id=? AND status='pending'`, tokenHash(nonce), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) ExistingGrant(ctx context.Context, service domain.Service, principal identity.Principal, option domain.Option, capabilityType string, canonicalPayload []byte, now time.Time) (*domain.Grant, error) {
	if err := option.Validate(); err != nil {
		return nil, err
	}
	var session any
	if option.Scope == domain.ScopeSession {
		session = principal.SessionFingerprint
	}
	query := `SELECT id,request_id,agent_id,COALESCE(session_fingerprint,''),service_id,scope,canonical_type,canonical_payload,display_snapshot,starts_at,expires_at,approver FROM grants WHERE service_id=? AND agent_id=? AND scope=? AND canonical_type=? AND canonical_payload=? AND ((? IS NULL AND session_fingerprint IS NULL) OR session_fingerprint=?) AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`
	args := []any{service.ID, principal.AgentID, option.Scope, capabilityType, string(canonicalPayload), session, session, now.Unix()}
	if option.Standing {
		query += ` AND expires_at IS NULL`
	} else if option.TTLSeconds != nil {
		query += ` AND (expires_at IS NULL OR expires_at>=?)`
		args = append(args, now.Add(time.Duration(*option.TTLSeconds)*time.Second).Unix())
	}
	query += ` ORDER BY (expires_at IS NULL) DESC,expires_at DESC,id ASC LIMIT 1`
	row := s.db.QueryRowContext(ctx, query, args...)
	var grant domain.Grant
	var payload, display string
	var starts int64
	var expires sql.NullInt64
	if err := row.Scan(&grant.ID, &grant.RequestID, &grant.AgentID, &grant.SessionFingerprint, &grant.ServiceID, &grant.Scope, &grant.CanonicalType, &payload, &display, &starts, &expires, &grant.Approver); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	grant.CanonicalPayload = json.RawMessage(payload)
	grant.StartsAt = time.Unix(starts, 0).UTC()
	_ = json.Unmarshal([]byte(display), &grant.Display)
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		grant.ExpiresAt = &value
	}
	return &grant, nil
}

// Authorize answers a legacy /v1/authorize check. scope is the scope the
// service asked with: a session ask is covered by a session grant for the
// verified session or by any active agent grant; a deprecated agent ask
// matches only agent grants exactly as before. It is read-only apart from the
// authorization event.
func (s *Store) Authorize(ctx context.Context, service domain.Service, principal identity.Principal, scope domain.Scope, capabilityType string, canonicalPayload []byte, correlationID string, now time.Time) (domain.AuthorizationResult, error) {
	result, err := authorizeTx(ctx, s.db, service, principal, scope, MatchOptions{}, capabilityType, canonicalPayload, now)
	if err != nil {
		return domain.AuthorizationResult{}, err
	}
	// Skip the write entirely while the stamp is fresh, so hot grants on
	// event-excluded services do not take the SQLite write lock per call.
	if result.Allowed {
		var lastUsed sql.NullInt64
		if err := s.db.QueryRowContext(ctx, `SELECT last_used_at FROM grants WHERE id=?`, result.GrantID).Scan(&lastUsed); err != nil {
			return domain.AuthorizationResult{}, err
		}
		if !lastUsed.Valid || lastUsed.Int64 <= now.Add(-grantUseResolution).Unix() || lastUsed.Int64 > now.Unix() {
			if err := recordGrantUse(ctx, s.db, result.GrantID, now); err != nil {
				return domain.AuthorizationResult{}, err
			}
		}
	}
	decision := "deny"
	if result.Allowed {
		decision = "allow"
	}
	capabilityFingerprint := capabilityHash(service.ID, capabilityType, canonicalPayload)
	sessionFingerprint := ""
	if scope == domain.ScopeSession {
		sessionFingerprint = principal.SessionFingerprint
	}
	if s.authorizationEventExcluded(service.ID) {
		return result, nil
	}
	_, auditErr := s.db.ExecContext(ctx, `INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,session_fingerprint,capability_fingerprint,grant_id,decision,reason,correlation_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)`, newID(), now.Unix(), service.ID, principal.AgentID, scope, nullableString(sessionFingerprint), capabilityFingerprint, nullableString(result.GrantID), decision, eventReason(scope, result), bounded(correlationID, 128))
	return result, auditErr
}

// AgentScopeDeprecatedReason marks, in the authorization event only, an allow
// produced by a deprecated agent-only ask. The response keeps an empty reason.
const AgentScopeDeprecatedReason = "agent_scope_deprecated"

// eventReason is the secret-free reason recorded for an authorization event.
// Agent asks are recorded with scope "agent"; their allows additionally carry
// the deprecation marker so operators can find services still asking that way.
func eventReason(scope domain.Scope, result domain.AuthorizationResult) string {
	if result.Allowed && scope == domain.ScopeAgent {
		return AgentScopeDeprecatedReason
	}
	return result.Reason
}

type AttestedAuthorizationResult struct {
	Authorization domain.AuthorizationResult
	Retry         bool
	Conflict      bool
}

// MatchOptions are the non-exact matches a service opted into for one
// request-attested check. Exact matching always comes first.
type MatchOptions struct {
	// FieldSubset lets a session-scoped password.read grant cover a request
	// for some of its fields (see fieldSubsetCovers).
	FieldSubset bool
	// TargetSubset lets a grant whose payload lists several targets cover a
	// request naming some of them (see targetSubsetCovers).
	TargetSubset bool
}

// AuthorizeAttested answers one request-attested check and records its replay
// snapshot. scope is the effective scope the service asked with (an omitted
// scope is a session ask); see Authorize for the matching rules.
func (s *Store) AuthorizeAttested(ctx context.Context, service domain.Service, principal identity.Principal, signerID, jti, requestFingerprint string, scope domain.Scope, options MatchOptions, capabilityType string, canonicalPayload []byte, correlationID string, attestationExpiresAt, now time.Time) (AttestedAuthorizationResult, error) {
	for attempt := 0; attempt < 20; attempt++ {
		result, err := s.authorizeAttestedOnce(ctx, service, principal, signerID, jti, requestFingerprint, scope, options, capabilityType, canonicalPayload, correlationID, attestationExpiresAt, now)
		if err == nil || !sqliteBusy(err) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return AttestedAuthorizationResult{}, ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
	}
	return AttestedAuthorizationResult{}, errors.New("authorization replay store busy")
}

func sqliteBusy(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "SQLITE_BUSY") || strings.Contains(err.Error(), "database is locked"))
}

func (s *Store) authorizeAttestedOnce(ctx context.Context, service domain.Service, principal identity.Principal, signerID, jti, requestFingerprint string, scope domain.Scope, options MatchOptions, capabilityType string, canonicalPayload []byte, correlationID string, attestationExpiresAt, now time.Time) (AttestedAuthorizationResult, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return AttestedAuthorizationResult{}, err
	}
	defer tx.Rollback()
	if existing, found, err := replayTx(ctx, tx, signerID, jti); err != nil {
		return AttestedAuthorizationResult{}, err
	} else if found {
		if existing.fingerprint != requestFingerprint {
			if err := s.insertAuthorizationEventTx(ctx, tx, service.ID, principal.AgentID, scope, "", "deny", "replay_conflict", correlationID, now); err != nil {
				return AttestedAuthorizationResult{}, err
			}
			if err := tx.Commit(); err != nil {
				return AttestedAuthorizationResult{}, err
			}
			return AttestedAuthorizationResult{Authorization: domain.AuthorizationResult{Allowed: false, Reason: "replay_conflict"}, Conflict: true}, nil
		}
		var result domain.AuthorizationResult
		if json.Unmarshal([]byte(existing.decision), &result) != nil {
			return AttestedAuthorizationResult{}, errors.New("replay snapshot invalid")
		}
		decision := "deny"
		if result.Allowed {
			decision = "allow"
		}
		if err := s.insertAuthorizationEventTx(ctx, tx, service.ID, principal.AgentID, scope, nullableString(result.GrantID), decision, "exact_retry", correlationID, now); err != nil {
			return AttestedAuthorizationResult{}, err
		}
		if err := tx.Commit(); err != nil {
			return AttestedAuthorizationResult{}, err
		}
		return AttestedAuthorizationResult{Authorization: result, Retry: true}, nil
	}
	result, err := authorizeTx(ctx, tx, service, principal, scope, options, capabilityType, canonicalPayload, now)
	if err != nil {
		return AttestedAuthorizationResult{}, err
	}
	if result.Allowed {
		if err := recordGrantUse(ctx, tx, result.GrantID, now); err != nil {
			return AttestedAuthorizationResult{}, err
		}
	}
	snapshot, err := json.Marshal(result)
	if err != nil {
		return AttestedAuthorizationResult{}, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO request_attestation_replays(signer_id,jti,request_fingerprint,decision_snapshot,created_at,expires_at,service_id) VALUES(?,?,?,?,?,?,?)`, signerID, jti, requestFingerprint, string(snapshot), now.Unix(), attestationExpiresAt.Unix(), service.ID)
	if err != nil {
		_ = tx.Rollback()
		return s.resolveConcurrentReplay(ctx, service, principal, signerID, jti, requestFingerprint, scope, correlationID, now)
	}
	decision := "deny"
	if result.Allowed {
		decision = "allow"
	}
	if err := s.insertAuthorizationEventTx(ctx, tx, service.ID, principal.AgentID, scope, nullableString(result.GrantID), decision, eventReason(scope, result), correlationID, now); err != nil {
		return AttestedAuthorizationResult{}, err
	}
	if err := tx.Commit(); err != nil {
		return AttestedAuthorizationResult{}, err
	}
	return AttestedAuthorizationResult{Authorization: result}, nil
}

type replayRecord struct{ fingerprint, decision string }

func replayTx(ctx context.Context, tx *sql.Tx, signerID, jti string) (replayRecord, bool, error) {
	var record replayRecord
	err := tx.QueryRowContext(ctx, `SELECT request_fingerprint,decision_snapshot FROM request_attestation_replays WHERE signer_id=? AND jti=?`, signerID, jti).Scan(&record.fingerprint, &record.decision)
	if errors.Is(err, sql.ErrNoRows) {
		return replayRecord{}, false, nil
	}
	return record, err == nil, err
}

func (s *Store) resolveConcurrentReplay(ctx context.Context, service domain.Service, principal identity.Principal, signerID, jti, requestFingerprint string, scope domain.Scope, correlationID string, now time.Time) (AttestedAuthorizationResult, error) {
	var fingerprint, snapshot string
	if err := s.db.QueryRowContext(ctx, `SELECT request_fingerprint,decision_snapshot FROM request_attestation_replays WHERE signer_id=? AND jti=?`, signerID, jti).Scan(&fingerprint, &snapshot); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return AttestedAuthorizationResult{}, errors.New("database is locked by concurrent replay")
		}
		return AttestedAuthorizationResult{}, err
	}
	if !hmac.Equal([]byte(fingerprint), []byte(requestFingerprint)) {
		_ = s.RecordAuthorizationFailure(ctx, service.ID, principal.AgentID, scope, "replay_conflict", correlationID, now)
		return AttestedAuthorizationResult{Authorization: domain.AuthorizationResult{Allowed: false, Reason: "replay_conflict"}, Conflict: true}, nil
	}
	var result domain.AuthorizationResult
	if json.Unmarshal([]byte(snapshot), &result) != nil {
		return AttestedAuthorizationResult{}, errors.New("replay snapshot invalid")
	}
	decision := "deny"
	if result.Allowed {
		decision = "allow"
	}
	if !s.authorizationEventExcluded(service.ID) {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,grant_id,decision,reason,correlation_id) VALUES(?,?,?,?,?,?,?,?,?)`, newID(), now.Unix(), nullableString(service.ID), nullableString(principal.AgentID), nullableString(string(scope)), nullableString(result.GrantID), decision, "exact_retry", bounded(correlationID, 128))
	}
	return AttestedAuthorizationResult{Authorization: result, Retry: true}, nil
}

// grantQuerier is satisfied by both *sql.DB and *sql.Tx.
type grantQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// authorizeTx decides one check without writing anything.
//
// A session ask (the default) is about the verified session: a session grant
// for that session is preferred, then, when the service opted in, a
// password.read field-subset session grant, then any active agent grant,
// standing or finite. An agent grant created by an operator standing override
// of a time-limited request is reported to session asks as a rolling lease
// (see leaseResult).
//
// A deprecated agent ask matches only agent grants and reports them exactly as
// stored, with no lease rewrite, so services that still send it keep their
// original semantics.
//
// When the service opted into target subsets, a grant listing several targets
// is tried only after every exact match failed, in the same scope order, so
// the opt-in never changes which grant an exact payload matches.
func authorizeTx(ctx context.Context, q grantQuerier, service domain.Service, principal identity.Principal, scope domain.Scope, options MatchOptions, capabilityType string, canonicalPayload []byte, now time.Time) (domain.AuthorizationResult, error) {
	if scope == domain.ScopeAgent {
		result, err := matchGrant(ctx, q, service, principal, domain.ScopeAgent, false, capabilityType, canonicalPayload, now)
		if err != nil || result.Allowed {
			return result, err
		}
		if options.TargetSubset {
			result, err = matchTargetSubset(ctx, q, service, principal, domain.ScopeAgent, false, capabilityType, canonicalPayload, now)
			if err != nil || result.Allowed {
				return result, err
			}
		}
		return denied(domain.ScopeAgent), nil
	}
	result, err := matchGrant(ctx, q, service, principal, domain.ScopeSession, true, capabilityType, canonicalPayload, now)
	if err != nil || result.Allowed {
		return result, err
	}
	if options.FieldSubset && capabilityType == "password.read" {
		result, err = authorizeReadFieldSubsetTx(ctx, q, service, principal, canonicalPayload, now)
		if err != nil || result.Allowed {
			return result, err
		}
	}
	result, err = matchGrant(ctx, q, service, principal, domain.ScopeAgent, true, capabilityType, canonicalPayload, now)
	if err != nil || result.Allowed {
		return result, err
	}
	if options.TargetSubset {
		for _, grantScope := range []domain.Scope{domain.ScopeSession, domain.ScopeAgent} {
			result, err = matchTargetSubset(ctx, q, service, principal, grantScope, true, capabilityType, canonicalPayload, now)
			if err != nil || result.Allowed {
				return result, err
			}
		}
	}
	return denied(domain.ScopeSession), nil
}

func denied(scope domain.Scope) domain.AuthorizationResult {
	return domain.AuthorizationResult{Allowed: false, Scope: scope, Reason: "no_matching_grant"}
}

// grantOrder is the preference among grants that match a check: standing
// grants win, then the latest expiry. For session asks (leases true) a
// non-overridden standing grant is preferred over an override of a
// time-limited request; agent asks keep the original order.
func grantOrder(leases bool) string {
	if leases {
		return `(expires_at IS NULL) DESC,(override_of='finite') ASC,expires_at DESC,id ASC`
	}
	return `(expires_at IS NULL) DESC,expires_at DESC,id ASC`
}

// matchGrant finds the best exact grant of one scope, in grantOrder. For
// session asks an override of a time-limited request is reported as a lease.
func matchGrant(ctx context.Context, q grantQuerier, service domain.Service, principal identity.Principal, grantScope domain.Scope, leases bool, capabilityType string, canonicalPayload []byte, now time.Time) (domain.AuthorizationResult, error) {
	var session any
	if grantScope == domain.ScopeSession {
		session = principal.SessionFingerprint
	}
	row := q.QueryRowContext(ctx, `SELECT id,expires_at,override_of FROM grants WHERE service_id=? AND agent_id=? AND scope=? AND canonical_type=? AND canonical_payload=? AND ((? IS NULL AND session_fingerprint IS NULL) OR session_fingerprint=?) AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY `+grantOrder(leases)+` LIMIT 1`, service.ID, principal.AgentID, grantScope, capabilityType, string(canonicalPayload), session, session, now.Unix())
	var grantID, overrideOf string
	var expires sql.NullInt64
	if err := row.Scan(&grantID, &expires, &overrideOf); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return denied(grantScope), nil
		}
		return domain.AuthorizationResult{}, err
	}
	return matchedResult(grantID, grantScope, leases, expires, overrideOf, now), nil
}

// matchTargetSubset finds the best grant of one scope whose payload covers
// the requested one as a target subset (see targetSubsetCovers). Candidates
// are the grants matchGrant would consider with any payload, tried in the
// same order, so the choice is deterministic.
func matchTargetSubset(ctx context.Context, q grantQuerier, service domain.Service, principal identity.Principal, grantScope domain.Scope, leases bool, capabilityType string, canonicalPayload []byte, now time.Time) (domain.AuthorizationResult, error) {
	requested, ok := targetSubsetObject(canonicalPayload)
	if !ok {
		return denied(grantScope), nil
	}
	var session any
	if grantScope == domain.ScopeSession {
		session = principal.SessionFingerprint
	}
	rows, err := q.QueryContext(ctx, `SELECT id,canonical_payload,expires_at,override_of FROM grants WHERE service_id=? AND agent_id=? AND scope=? AND canonical_type=? AND ((? IS NULL AND session_fingerprint IS NULL) OR session_fingerprint=?) AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY `+grantOrder(leases), service.ID, principal.AgentID, grantScope, capabilityType, session, session, now.Unix())
	if err != nil {
		return domain.AuthorizationResult{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var grantID, payload, overrideOf string
		var expires sql.NullInt64
		if err := rows.Scan(&grantID, &payload, &expires, &overrideOf); err != nil {
			return domain.AuthorizationResult{}, err
		}
		if granted, ok := targetSubsetObject([]byte(payload)); ok && targetSubsetCovers(granted, requested) {
			return matchedResult(grantID, grantScope, leases, expires, overrideOf, now), nil
		}
	}
	return denied(grantScope), rows.Err()
}

// targetSubsetObject reads a canonical payload as a JSON object. Both
// payloads of a target-subset check are canonical, so each member's raw
// bytes are its canonical form and compare byte for byte.
func targetSubsetObject(payload []byte) (map[string]json.RawMessage, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(payload, &object) != nil || object == nil {
		return nil, false
	}
	return object, true
}

// targetSubsetCovers reports whether a grant payload covers a requested one
// as a target subset: both have exactly the same keys, every member that is
// not a non-empty array in the request is equal, and every element of a
// non-empty array in the request equals some element of the grant's array
// under the same key. An empty requested array names no target, so it must
// equal the grant's.
func targetSubsetCovers(granted, requested map[string]json.RawMessage) bool {
	if len(granted) != len(requested) {
		return false
	}
	for key, want := range requested {
		have, found := granted[key]
		if !found {
			return false
		}
		if bytes.Equal(have, want) {
			continue
		}
		var wantList, haveList []json.RawMessage
		if json.Unmarshal(want, &wantList) != nil || len(wantList) == 0 || json.Unmarshal(have, &haveList) != nil || haveList == nil {
			return false
		}
		for _, element := range wantList {
			if !slices.ContainsFunc(haveList, func(candidate json.RawMessage) bool { return bytes.Equal(candidate, element) }) {
				return false
			}
		}
	}
	return true
}

// matchedResult reports a matched grant. For session asks an operator
// standing override of a time-limited request is reported as a lease.
func matchedResult(grantID string, grantScope domain.Scope, leases bool, expires sql.NullInt64, overrideOf string, now time.Time) domain.AuthorizationResult {
	if leases && overrideOf == "finite" && !expires.Valid {
		return leaseResult(grantID, now)
	}
	var expiresAt *time.Time
	if expires.Valid {
		value := time.Unix(expires.Int64, 0).UTC()
		expiresAt = &value
	}
	return allowed(grantID, grantScope, expiresAt, overrideOf != "")
}

func allowed(grantID string, scope domain.Scope, expiresAt *time.Time, overridden bool) domain.AuthorizationResult {
	coveredBy, standing := scope, expiresAt == nil
	return domain.AuthorizationResult{Allowed: true, GrantID: grantID, Scope: scope, ExpiresAt: expiresAt, CoveredBy: &coveredBy, Standing: &standing, Overridden: &overridden}
}

// leaseResult reports an operator standing override of a time-limited request
// as the session lease the requester asked for: session scope, not standing,
// expiring OverrideLease after this check. Every later check moves the expiry
// forward, so the lease lasts exactly as long as the underlying grant.
func leaseResult(grantID string, now time.Time) domain.AuthorizationResult {
	expires := LeaseExpiry(now)
	return allowed(grantID, domain.ScopeSession, &expires, true)
}

// LeaseExpiry is the whole-second expiry of an override lease checked at now.
func LeaseExpiry(now time.Time) time.Time {
	return time.Unix(now.Unix(), 0).UTC().Add(domain.OverrideLease)
}

// A service may opt into letting a grant that names several fields cover a
// request for some of them. The field names are opaque here: the service
// owns their vocabulary and validates it when the grant is requested. Every
// other member of the payload must be equal.
func authorizeReadFieldSubsetTx(ctx context.Context, q grantQuerier, service domain.Service, principal identity.Principal, requested []byte, now time.Time) (domain.AuthorizationResult, error) {
	notFound := denied(domain.ScopeSession)
	requestRest, requestFields, ok := fieldScope(requested)
	if !ok {
		return notFound, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT id,canonical_payload,expires_at FROM grants WHERE service_id=? AND agent_id=? AND scope='session' AND session_fingerprint=? AND canonical_type='password.read' AND revoked_at IS NULL AND expires_at>? ORDER BY expires_at DESC,id ASC`, service.ID, principal.AgentID, principal.SessionFingerprint, now.Unix())
	if err != nil {
		return notFound, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, payload string
		var expires sql.NullInt64
		if err := rows.Scan(&id, &payload, &expires); err != nil {
			return notFound, err
		}
		rest, fields, valid := fieldScope([]byte(payload))
		if !valid || !fieldSubsetCovers(rest, fields, requestRest, requestFields) {
			continue
		}
		var expiresAt *time.Time
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			expiresAt = &value
		}
		return allowed(id, domain.ScopeSession, expiresAt, false), nil
	}
	return notFound, rows.Err()
}

// fieldScope splits a canonical payload into its field selection and its
// other members. The selection is exactly one of "field" (one name) or
// "fields" (a non-empty list of distinct names); names are non-empty strings
// with no meaning to this package.
func fieldScope(payload []byte) (map[string]json.RawMessage, map[string]struct{}, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(payload, &object) != nil || object == nil {
		return nil, nil, false
	}
	one, hasOne := object["field"]
	many, hasMany := object["fields"]
	if hasOne == hasMany {
		return nil, nil, false
	}
	var names []string
	if hasOne {
		var name string
		if json.Unmarshal(one, &name) != nil {
			return nil, nil, false
		}
		names = []string{name}
	} else if json.Unmarshal(many, &names) != nil || len(names) == 0 {
		return nil, nil, false
	}
	set := make(map[string]struct{}, len(names))
	for _, name := range names {
		if name == "" {
			return nil, nil, false
		}
		set[name] = struct{}{}
	}
	if len(set) != len(names) {
		return nil, nil, false
	}
	delete(object, "field")
	delete(object, "fields")
	return object, set, true
}

// fieldSubsetCovers reports whether a grant covers a request as a field
// subset: every requested field is granted, and the two payloads have the
// same other members with equal values. Both payloads are canonical, so
// members compare byte for byte. A member that qualifies one field (such as
// which attachment) is therefore part of the match in both directions.
func fieldSubsetCovers(grantedRest map[string]json.RawMessage, granted map[string]struct{}, requestedRest map[string]json.RawMessage, requested map[string]struct{}) bool {
	if len(grantedRest) != len(requestedRest) {
		return false
	}
	for key, want := range requestedRest {
		if have, found := grantedRest[key]; !found || !bytes.Equal(have, want) {
			return false
		}
	}
	for field := range requested {
		if _, found := granted[field]; !found {
			return false
		}
	}
	return true
}

// authorizationEventExcluded reports whether this service's authorization
// events are configured not to be persisted. Only the audit row is dropped:
// the decision, the attestation replay claim that backs it, and the grants
// table are untouched, so authorization behaviour is identical either way.
func (s *Store) authorizationEventExcluded(serviceID string) bool {
	set := s.excludedEvents.Load()
	return set != nil && (*set)[serviceID]
}

func (s *Store) insertAuthorizationEventTx(ctx context.Context, tx *sql.Tx, serviceID, agentID string, scope domain.Scope, grantID any, decision, reason, correlationID string, now time.Time) error {
	if s.authorizationEventExcluded(serviceID) {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,grant_id,decision,reason,correlation_id) VALUES(?,?,?,?,?,?,?,?,?)`, newID(), now.Unix(), nullableString(serviceID), nullableString(agentID), nullableString(string(scope)), grantID, decision, reason, bounded(correlationID, 128))
	return err
}

func (s *Store) RecordAuthorizationFailure(ctx context.Context, serviceID, agentID string, scope domain.Scope, reason, correlationID string, now time.Time) error {
	if s.authorizationEventExcluded(serviceID) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,decision,reason,correlation_id) VALUES(?,?,?,?,?,'deny',?,?)`, newID(), now.Unix(), nullableString(serviceID), nullableString(agentID), nullableString(string(scope)), reason, bounded(correlationID, 128))
	return err
}

func (s *Store) RevokeGrant(ctx context.Context, grantID, actorType, actorID, reason string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := revokeGrantTx(ctx, tx, grantID, actorType, actorID, reason, now); err != nil {
		return err
	}
	return tx.Commit()
}

func revokeGrantTx(ctx context.Context, tx *sql.Tx, grantID, actorType, actorID, reason string, now time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE grants SET revoked_at=?,revoked_by=?,revoke_reason=? WHERE id=? AND revoked_at IS NULL`, now.Unix(), actorID, bounded(reason, 500), grantID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, now, "grant.revoked", actorType, actorID, "grant", grantID, map[string]any{"reason": bounded(reason, 500)}); err != nil {
		return err
	}
	if err := enqueueRevocationNotificationTx(ctx, tx, grantID, now); err != nil {
		return err
	}
	return nil
}

func (s *Store) ReleaseGrant(ctx context.Context, grantID string, principal identity.Principal, now time.Time) (bool, string, error) {
	return s.releaseGrant(ctx, grantID, "", "agent", principal, now)
}

func (s *Store) ReleaseServiceGrant(ctx context.Context, grantID, serviceID string, principal identity.Principal, now time.Time) (bool, string, error) {
	return s.releaseGrant(ctx, grantID, serviceID, "service", principal, now)
}

func (s *Store) releaseGrant(ctx context.Context, grantID, serviceID, requestedBy string, principal identity.Principal, now time.Time) (bool, string, error) {
	var agentID, sessionFingerprint, scope, ownerServiceID string
	var expiresAt, revokedAt sql.NullInt64
	if err := s.db.QueryRowContext(ctx, `SELECT agent_id,COALESCE(session_fingerprint,''),scope,service_id,expires_at,revoked_at FROM grants WHERE id=?`, grantID).Scan(&agentID, &sessionFingerprint, &scope, &ownerServiceID, &expiresAt, &revokedAt); err != nil {
		return false, "", ErrNotFound
	}
	if (serviceID != "" && ownerServiceID != serviceID) || agentID != principal.AgentID || (scope == string(domain.ScopeSession) && sessionFingerprint != principal.SessionFingerprint) {
		return false, "", ErrNotFound
	}
	if revokedAt.Valid {
		if serviceID != "" {
			return true, "", nil
		}
		return false, "", ErrNotFound
	}
	if expiresAt.Valid && expiresAt.Int64 <= now.Unix() {
		return false, "", ErrNotFound
	}
	var requestID string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM grant_release_requests WHERE grant_id=? AND status='pending'`, grantID).Scan(&requestID)
	if err == nil {
		return false, requestID, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, "", err
	}
	requestID = newID()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO grant_release_requests(id,grant_id,agent_id,owner_kind,service_id,requested_by,status,notification_state,created_at) SELECT ?,id,agent_id,owner_kind,service_id,?,'pending','pending',? FROM grants WHERE id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, requestID, requestedBy, now.Unix(), grantID, now.Unix())
	if err != nil {
		return false, "", err
	}
	inserted, _ := result.RowsAffected()
	if inserted == 1 {
		if err := insertAuditTx(ctx, tx, now, "grant.release_requested", "agent", principal.AgentID, "grant", grantID, map[string]any{"release_request_id": requestID, "requested_by": requestedBy}); err != nil {
			return false, "", err
		}
	} else if err := tx.QueryRowContext(ctx, `SELECT id FROM grant_release_requests WHERE grant_id=? AND status='pending'`, grantID).Scan(&requestID); err != nil {
		return false, "", ErrNotFound
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return false, requestID, nil
}

const releaseRequestSelect = `SELECT rr.id,rr.grant_id,rr.agent_id,rr.service_id,s.display_name,g.canonical_type,g.display_snapshot,r.channel_adapter,r.channel_target,rr.requested_by,rr.status,rr.notification_state,rr.message_reference,rr.created_at FROM grant_release_requests rr JOIN grants g ON g.id=rr.grant_id JOIN requests r ON r.id=g.request_id JOIN services s ON s.id=rr.service_id`

func scanReleaseRequest(row interface{ Scan(...any) error }) (domain.GrantReleaseRequest, error) {
	var request domain.GrantReleaseRequest
	var display string
	var created int64
	err := row.Scan(&request.ID, &request.GrantID, &request.AgentID, &request.ServiceID, &request.ServiceDisplayName, &request.CanonicalType, &display, &request.Channel.Adapter, &request.Channel.Target, &request.RequestedBy, &request.Status, &request.NotificationState, &request.MessageReference, &created)
	if err != nil {
		return request, err
	}
	_ = json.Unmarshal([]byte(display), &request.Display)
	request.CreatedAt = time.Unix(created, 0).UTC()
	return request, nil
}

func (s *Store) GrantReleaseRequest(ctx context.Context, requestID string) (domain.GrantReleaseRequest, error) {
	return scanReleaseRequest(s.db.QueryRowContext(ctx, releaseRequestSelect+` WHERE rr.id=?`, requestID))
}

func (s *Store) MarkReleaseNotification(ctx context.Context, requestID, state, messageReference string, now time.Time) error {
	result, err := s.db.ExecContext(ctx, `UPDATE grant_release_requests SET notification_state=?,message_reference=CASE WHEN ?<>'' THEN ? ELSE message_reference END,notification_attempts=notification_attempts+1,notification_last_attempt_at=? WHERE id=? AND status='pending'`, state, messageReference, messageReference, now.Unix(), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) PendingReleaseNotifications(ctx context.Context, now time.Time, retryAfter time.Duration, limit int) ([]domain.GrantReleaseRequest, error) {
	rows, err := s.db.QueryContext(ctx, releaseRequestSelect+` WHERE rr.status='pending' AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>?) AND rr.notification_state IN ('pending','failed') AND (rr.notification_last_attempt_at IS NULL OR rr.notification_last_attempt_at<=?) ORDER BY rr.created_at LIMIT ?`, now.Unix(), now.Add(-retryAfter).Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var requests []domain.GrantReleaseRequest
	for rows.Next() {
		request, err := scanReleaseRequest(rows)
		if err != nil {
			return nil, err
		}
		requests = append(requests, request)
	}
	return requests, rows.Err()
}

func (s *Store) IssueReleaseOperatorNonce(ctx context.Context, requestID, nonce string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE grant_release_requests SET operator_nonce_hash=? WHERE id=? AND status='pending'`, tokenHash(nonce), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) IssueReleaseDecisionNonce(ctx context.Context, requestID, nonce string) error {
	result, err := s.db.ExecContext(ctx, `UPDATE grant_release_requests SET decision_nonce_hash=? WHERE id=? AND status='pending'`, tokenHash(nonce), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) DecideGrantRelease(ctx context.Context, requestID, nonce, actor string, approve bool, now time.Time) error {
	return s.decideGrantRelease(ctx, requestID, nonce, "operator_nonce_hash", actor, approve, now)
}

func (s *Store) DecideGrantReleaseChannel(ctx context.Context, requestID, nonce, actor string, approve bool, now time.Time) error {
	return s.decideGrantRelease(ctx, requestID, nonce, "decision_nonce_hash", actor, approve, now)
}

func (s *Store) decideGrantRelease(ctx context.Context, requestID, nonce, nonceColumn, actor string, approve bool, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var grantID, expectedHash, status string
	if nonceColumn != "operator_nonce_hash" && nonceColumn != "decision_nonce_hash" {
		return ErrDecisionReplay
	}
	if err := tx.QueryRowContext(ctx, `SELECT grant_id,`+nonceColumn+`,status FROM grant_release_requests WHERE id=?`, requestID).Scan(&grantID, &expectedHash, &status); err != nil {
		return err
	}
	if status != "pending" {
		return ErrRequestSettled
	}
	if tokenHash(nonce) != expectedHash {
		return ErrDecisionReplay
	}
	decision := "denied"
	if approve {
		decision = "approved"
		result, err := tx.ExecContext(ctx, `UPDATE grants SET revoked_at=?,revoked_by=?,revoke_reason=CASE WHEN expires_at IS NULL THEN 'standing_release_approved' ELSE 'release_approved' END WHERE id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, now.Unix(), actor, grantID, now.Unix())
		if err != nil {
			return err
		}
		if count, _ := result.RowsAffected(); count != 1 {
			return ErrNotFound
		}
		if err := enqueueRevocationNotificationTx(ctx, tx, grantID, now); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE grant_release_requests SET status=?,notification_state='settled',decided_by=?,decided_at=?,operator_nonce_hash=? WHERE id=? AND status='pending'`, decision, actor, now.Unix(), tokenHash(newID()), requestID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrRequestSettled
	}
	eventType := "grant.release_denied"
	if approve {
		eventType = "grant.revoked"
	}
	if err := insertAuditTx(ctx, tx, now, eventType, "human", actor, "grant", grantID, map[string]any{"release_request_id": requestID}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ActiveGrantsForAgent(ctx context.Context, principal identity.Principal, now time.Time) ([]domain.Grant, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,request_id,agent_id,COALESCE(session_fingerprint,''),service_id,scope,canonical_type,canonical_payload,display_snapshot,starts_at,expires_at,approver FROM grants WHERE agent_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) AND (scope='agent' OR session_fingerprint=?) ORDER BY (expires_at IS NULL) DESC,starts_at DESC`, principal.AgentID, now.Unix(), principal.SessionFingerprint)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var grants []domain.Grant
	for rows.Next() {
		var grant domain.Grant
		var payload, display string
		var starts int64
		var expires sql.NullInt64
		if err := rows.Scan(&grant.ID, &grant.RequestID, &grant.AgentID, &grant.SessionFingerprint, &grant.ServiceID, &grant.Scope, &grant.CanonicalType, &payload, &display, &starts, &expires, &grant.Approver); err != nil {
			return nil, err
		}
		grant.CanonicalPayload = json.RawMessage(payload)
		grant.StartsAt = time.Unix(starts, 0).UTC()
		_ = json.Unmarshal([]byte(display), &grant.Display)
		if expires.Valid {
			value := time.Unix(expires.Int64, 0).UTC()
			grant.ExpiresAt = &value
		}
		grants = append(grants, grant)
	}
	return grants, rows.Err()
}

func (s *Store) PruneAuthorizationEvents(ctx context.Context, cutoff time.Time, batchSize int, now time.Time) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM authorization_events WHERE id IN (SELECT id FROM authorization_events WHERE created_at<? ORDER BY created_at,id LIMIT ?)`, cutoff.Unix(), batchSize)
	if err != nil {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO maintenance_state(name,last_error) VALUES('authorization_prune',?) ON CONFLICT(name) DO UPDATE SET last_error=excluded.last_error`, "prune_failed")
		return 0, err
	}
	count, _ := result.RowsAffected()
	_, err = s.db.ExecContext(ctx, `INSERT INTO maintenance_state(name,last_success_at,last_error) VALUES('authorization_prune',?,'') ON CONFLICT(name) DO UPDATE SET last_success_at=excluded.last_success_at,last_error=''`, now.Unix())
	return count, err
}

func (s *Store) PruneRequestAttestationReplays(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	result, err := s.db.ExecContext(ctx, `DELETE FROM request_attestation_replays WHERE rowid IN (SELECT rowid FROM request_attestation_replays WHERE expires_at<? ORDER BY expires_at,signer_id,jti LIMIT ?)`, cutoff.Unix(), batchSize)
	if err != nil {
		return 0, err
	}
	count, _ := result.RowsAffected()
	return count, nil
}

func (s *Store) ExpireRequests(ctx context.Context, now time.Time, limit int) ([]domain.Request, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM requests WHERE status='pending' AND expires_at>0 AND expires_at<=? ORDER BY expires_at,id LIMIT ?`, now.Unix(), limit)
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
	var expired []domain.Request
	for _, id := range ids {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return expired, err
		}
		result, err := tx.ExecContext(ctx, `UPDATE requests SET status='expired',notification_state='settled' WHERE id=? AND status='pending'`, id)
		if err != nil {
			tx.Rollback()
			return expired, err
		}
		if count, _ := result.RowsAffected(); count == 1 {
			if err := insertAuditTx(ctx, tx, now, "request.expired", "system", "request-expiry", "request", id, map[string]any{}); err != nil {
				tx.Rollback()
				return expired, err
			}
			if err := tx.Commit(); err != nil {
				return expired, err
			}
			request, err := s.Request(ctx, id)
			if err == nil {
				expired = append(expired, request)
			}
		} else {
			tx.Rollback()
		}
	}
	return expired, nil
}

type OperatorSnapshot struct {
	PendingRequests      []map[string]any `json:"pending_requests"`
	PendingReleases      []map[string]any `json:"pending_releases"`
	ActiveGrants         []map[string]any `json:"active_grants"`
	RecentAuthorizations []map[string]any `json:"recent_authorizations"`
	Services             []map[string]any `json:"services"`
	Agents               []map[string]any `json:"agents"`
	PrincipalIssuers     []map[string]any `json:"principal_issuers"`
	IssuerPrincipals     []map[string]any `json:"issuer_principals"`
	ServiceIdentities    []map[string]any `json:"service_identities"`
}

func (s *Store) OperatorSnapshot(ctx context.Context, now time.Time) (OperatorSnapshot, error) {
	var snapshot OperatorSnapshot
	requests, err := s.db.QueryContext(ctx, `SELECT id,agent_id,owner_kind,service_id,purpose,canonical_type,validation_snapshot,created_at,expires_at,notification_state FROM requests WHERE status='pending' ORDER BY created_at`)
	if err != nil {
		return snapshot, err
	}
	for requests.Next() {
		var id, agentID, ownerKind, serviceID, purpose, capabilityType, validation, notification string
		var created, expires int64
		if err := requests.Scan(&id, &agentID, &ownerKind, &serviceID, &purpose, &capabilityType, &validation, &created, &expires, &notification); err != nil {
			requests.Close()
			return snapshot, err
		}
		var callback domain.ValidationResponse
		_ = json.Unmarshal([]byte(validation), &callback)
		row := map[string]any{"id": id, "agent_id": agentID, "service_id": serviceID, "purpose": purpose, "canonical_type": capabilityType, "display": callback.Display, "owner_kind": ownerKind, "options": ApprovalOptionsFor(ownerKind, callback), "created_at": time.Unix(created, 0).UTC(), "notification_state": notification}
		if expires > 0 {
			row["expires_at"] = time.Unix(expires, 0).UTC()
		}
		if len(callback.AdditionalData) > 0 {
			row["additional_data"] = callback.AdditionalData
		}
		snapshot.PendingRequests = append(snapshot.PendingRequests, row)
	}
	requests.Close()
	releases, err := s.db.QueryContext(ctx, `SELECT rr.id,rr.grant_id,rr.agent_id,rr.service_id,rr.requested_by,rr.created_at,g.canonical_type,g.display_snapshot FROM grant_release_requests rr JOIN grants g ON g.id=rr.grant_id WHERE rr.status='pending' AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>?) ORDER BY rr.created_at`, now.Unix())
	if err != nil {
		return snapshot, err
	}
	for releases.Next() {
		var id, grantID, agentID, serviceID, requestedBy, capabilityType, display string
		var created int64
		if err := releases.Scan(&id, &grantID, &agentID, &serviceID, &requestedBy, &created, &capabilityType, &display); err != nil {
			releases.Close()
			return snapshot, err
		}
		var displayValue domain.Display
		_ = json.Unmarshal([]byte(display), &displayValue)
		snapshot.PendingReleases = append(snapshot.PendingReleases, map[string]any{"id": id, "grant_id": grantID, "agent_id": agentID, "service_id": serviceID, "requested_by": requestedBy, "canonical_type": capabilityType, "display": displayValue, "created_at": time.Unix(created, 0).UTC()})
	}
	if err := releases.Close(); err != nil {
		return snapshot, err
	}
	grants, err := s.db.QueryContext(ctx, `SELECT id,agent_id,owner_kind,service_id,scope,canonical_type,display_snapshot,starts_at,expires_at,last_used_at,override_of FROM grants WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY (expires_at IS NULL) DESC,starts_at DESC`, now.Unix())
	if err != nil {
		return snapshot, err
	}
	for grants.Next() {
		var id, agentID, ownerKind, serviceID, scope, capabilityType, display, overrideOf string
		var starts int64
		var expires, lastUsed sql.NullInt64
		if err := grants.Scan(&id, &agentID, &ownerKind, &serviceID, &scope, &capabilityType, &display, &starts, &expires, &lastUsed, &overrideOf); err != nil {
			grants.Close()
			return snapshot, err
		}
		var displayValue domain.Display
		_ = json.Unmarshal([]byte(display), &displayValue)
		row := map[string]any{"id": id, "agent_id": agentID, "owner_kind": ownerKind, "service_id": serviceID, "scope": scope, "canonical_type": capabilityType, "display": displayValue, "starts_at": time.Unix(starts, 0).UTC(), "standing": !expires.Valid, "overridden": overrideOf != ""}
		if overrideOf != "" {
			// "finite" or "standing": what the operator override replaced.
			row["override_of"] = overrideOf
		}
		if expires.Valid {
			row["expires_at"] = time.Unix(expires.Int64, 0).UTC()
		}
		if lastUsed.Valid {
			row["last_used_at"] = time.Unix(lastUsed.Int64, 0).UTC()
		}
		snapshot.ActiveGrants = append(snapshot.ActiveGrants, row)
	}
	grants.Close()
	auths, err := s.db.QueryContext(ctx, `SELECT created_at,COALESCE(service_id,''),COALESCE(agent_id,''),COALESCE(scope,''),decision,reason,COALESCE(grant_id,'') FROM authorization_events ORDER BY created_at DESC,id DESC LIMIT 100`)
	if err != nil {
		return snapshot, err
	}
	for auths.Next() {
		var created int64
		var serviceID, agentID, scope, decision, reason string
		var grantID string
		if err := auths.Scan(&created, &serviceID, &agentID, &scope, &decision, &reason, &grantID); err != nil {
			auths.Close()
			return snapshot, err
		}
		snapshot.RecentAuthorizations = append(snapshot.RecentAuthorizations, map[string]any{"created_at": time.Unix(created, 0).UTC(), "service_id": serviceID, "agent_id": agentID, "scope": scope, "decision": decision, "reason": reason, "grant_id": grantID})
	}
	auths.Close()
	services, err := s.db.QueryContext(ctx, `SELECT s.id,s.display_name,s.enabled,COUNT(t.id),s.callback_last_checked_at,s.callback_last_success_at,s.callback_last_error,s.callback_origin,s.revision,s.expose_session_id,s.expose_principal_on_denial,s.list_agents,(SELECT COUNT(*) FROM grant_revocation_notifications n WHERE n.service_id=s.id AND n.state IN ('pending','failed')),(SELECT COUNT(*) FROM grant_revocation_notifications n WHERE n.service_id=s.id AND n.state='abandoned') FROM services s LEFT JOIN service_tokens t ON t.service_id=s.id AND t.enabled=1 GROUP BY s.id ORDER BY s.id`)
	if err != nil {
		return snapshot, err
	}
	for services.Next() {
		var id, name string
		var enabled, exposeSessionID, exposePrincipalOnDenial, listAgents bool
		var tokenCount, revocationBacklog, revocationAbandoned int
		var revision int64
		var callbackChecked, callbackSuccess sql.NullInt64
		var callbackError, callbackOrigin string
		if err := services.Scan(&id, &name, &enabled, &tokenCount, &callbackChecked, &callbackSuccess, &callbackError, &callbackOrigin, &revision, &exposeSessionID, &exposePrincipalOnDenial, &listAgents, &revocationBacklog, &revocationAbandoned); err != nil {
			return snapshot, err
		}
		row := map[string]any{"id": id, "display_name": name, "revision": revision, "expose_session_id": exposeSessionID, "expose_principal_on_denial": exposePrincipalOnDenial, "list_agents": listAgents, "callback_origin": callbackOrigin, "validation_url": config.ValidationCallbackURL(callbackOrigin), "revocation_url": config.RevocationCallbackURL(callbackOrigin), "revocation_backlog": revocationBacklog, "revocation_abandoned": revocationAbandoned, "enabled": enabled, "active_token_count": tokenCount, "callback_healthy": callbackChecked.Valid && callbackError == ""}
		if callbackChecked.Valid {
			row["callback_last_checked_at"] = time.Unix(callbackChecked.Int64, 0).UTC()
		}
		if callbackSuccess.Valid {
			row["callback_last_success_at"] = time.Unix(callbackSuccess.Int64, 0).UTC()
		}
		if callbackError != "" {
			row["callback_error"] = callbackError
		}
		snapshot.Services = append(snapshot.Services, row)
	}
	services.Close()
	// Issuer principals own keyless rows only for foreign keys; they are not
	// registrations and are listed through their issuer instead.
	agents, err := s.db.QueryContext(ctx, `SELECT a.id,a.enabled,COUNT(k.id) FROM agents a LEFT JOIN agent_keys k ON k.agent_id=a.id AND k.enabled=1 WHERE instr(a.id,'.')=0 GROUP BY a.id ORDER BY a.id`)
	if err != nil {
		return snapshot, err
	}
	for agents.Next() {
		var id string
		var enabled bool
		var keyCount int
		if err := agents.Scan(&id, &enabled, &keyCount); err != nil {
			return snapshot, err
		}
		snapshot.Agents = append(snapshot.Agents, map[string]any{"id": id, "enabled": enabled, "active_key_count": keyCount})
	}
	agents.Close()
	principals, err := s.db.QueryContext(ctx, `SELECT id,enabled FROM agents WHERE instr(id,'.')>0 ORDER BY id`)
	if err != nil {
		return snapshot, err
	}
	snapshot.IssuerPrincipals = []map[string]any{}
	for principals.Next() {
		var id string
		var enabled bool
		if err := principals.Scan(&id, &enabled); err != nil {
			principals.Close()
			return snapshot, err
		}
		snapshot.IssuerPrincipals = append(snapshot.IssuerPrincipals, map[string]any{"id": id, "enabled": enabled})
	}
	if err := principals.Close(); err != nil {
		return snapshot, err
	}
	identities, err := s.ServiceIdentities(ctx)
	if err != nil {
		return snapshot, err
	}
	snapshot.ServiceIdentities = make([]map[string]any, 0, len(identities))
	for _, item := range identities {
		snapshot.ServiceIdentities = append(snapshot.ServiceIdentities, map[string]any{"id": item.ID, "enabled": item.Enabled, "enrolled_by": item.EnrolledBy, "active_key_count": len(item.PublicKeys), "etag": item.ETag, "created_at": item.CreatedAt, "updated_at": item.UpdatedAt})
	}
	return snapshot, nil
}

func (s *Store) SetAgentEnabled(ctx context.Context, id string, enabled bool, actor string, now time.Time) error {
	if err := s.setEnabled(ctx, "agents", id, enabled, actor, now); err != nil {
		return err
	}
	return s.refreshAgents(ctx)
}

// SetIssuedPrincipalEnabled switches one principal-issuer agent ID on or off,
// recording a keyless row for it first if it has none yet.
func (s *Store) SetIssuedPrincipalEnabled(ctx context.Context, id string, enabled bool, actor string, now time.Time) error {
	if err := s.setEnabledProvisioned(ctx, "agents", id, enabled, actor, now, true); err != nil {
		return err
	}
	return s.refreshAgents(ctx)
}

func (s *Store) SetServiceEnabled(ctx context.Context, id string, enabled bool, actor string, now time.Time) error {
	return s.SetServiceEnabledAs(ctx, id, enabled, "human", actor, 0, now)
}

func (s *Store) setEnabled(ctx context.Context, table, id string, enabled bool, actor string, now time.Time) error {
	return s.setEnabledProvisioned(ctx, table, id, enabled, actor, now, false)
}

// setEnabledProvisioned toggles a row; with provision it first records a
// keyless agent row in the same transaction, for issuer principals.
func (s *Store) setEnabledProvisioned(ctx context.Context, table, id string, enabled bool, actor string, now time.Time, provision bool) error {
	if table != "agents" && table != "services" {
		return ErrNotFound
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if provision {
		if table != "agents" {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents(id,enabled,created_at,updated_at) VALUES(?,1,?,?) ON CONFLICT(id) DO NOTHING`, id, now.Unix(), now.Unix()); err != nil {
			return err
		}
	}
	result, err := tx.ExecContext(ctx, `UPDATE `+table+` SET enabled=?,updated_at=? WHERE id=?`, enabled, now.Unix(), id)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return ErrNotFound
	}
	objectType := strings.TrimSuffix(table, "s")
	if err := insertAuditTx(ctx, tx, now, objectType+".state_changed", "human", actor, objectType, id, map[string]any{"enabled": enabled}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) appendAudit(ctx context.Context, now time.Time, eventType, actorType, actorID, objectType, objectID string, metadata map[string]any) error {
	encoded, _ := json.Marshal(auditMetadata(ctx, actorType, actorID, metadata))
	_, err := s.db.ExecContext(ctx, `INSERT INTO audit_events(id,created_at,event_type,actor_type,actor_id,object_type,object_id,metadata) VALUES(?,?,?,?,?,?,?,?)`, newID(), now.Unix(), eventType, actorType, actorID, objectType, objectID, string(encoded))
	return err
}

func insertAuditTx(ctx context.Context, tx *sql.Tx, now time.Time, eventType, actorType, actorID, objectType, objectID string, metadata map[string]any) error {
	encoded, _ := json.Marshal(auditMetadata(ctx, actorType, actorID, metadata))
	_, err := tx.ExecContext(ctx, `INSERT INTO audit_events(id,created_at,event_type,actor_type,actor_id,object_type,object_id,metadata) VALUES(?,?,?,?,?,?,?,?)`, newID(), now.Unix(), eventType, actorType, actorID, objectType, objectID, string(encoded))
	return err
}

func activeSets(ctx context.Context, tx *sql.Tx, query string) (map[string]map[string]bool, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	sets := map[string]map[string]bool{}
	for rows.Next() {
		var owner, value string
		if err := rows.Scan(&owner, &value); err != nil {
			return nil, err
		}
		if sets[owner] == nil {
			sets[owner] = map[string]bool{}
		}
		sets[owner][value] = true
	}
	return sets, rows.Err()
}

func equalSet(left, right map[string]bool) bool {
	if len(left) != len(right) {
		return false
	}
	for value := range left {
		if !right[value] {
			return false
		}
	}
	return true
}

func duplicateKey(params CreateRequestParams) string {
	ttl := ""
	if params.Requested.TTLSeconds != nil {
		ttl = fmt.Sprint(*params.Requested.TTLSeconds)
	}
	data := strings.Join([]string{params.Principal.AgentID, params.Principal.SessionFingerprint, params.Channel.Adapter, params.Channel.Target, params.Input.Purpose, params.Service.ID, params.Input.Type, string(params.RawPayload), string(params.Requested.Scope), fmt.Sprint(params.Requested.Standing), ttl}, "\x00")
	sum := sha256.Sum256([]byte(data))
	return hex.EncodeToString(sum[:])
}

func optionAllowed(validation domain.ValidationResponse, selected domain.Option) bool {
	options := append([]domain.Option{validation.RequestedOption}, validation.ApprovalOptions...)
	selectedJSON, _ := json.Marshal(selected)
	for _, option := range options {
		optionJSON, _ := json.Marshal(option)
		if string(optionJSON) == string(selectedJSON) {
			return true
		}
	}
	return false
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func capabilityHash(serviceID, capabilityType string, payload []byte) string {
	sum := sha256.Sum256(append([]byte(serviceID+"\x00"+capabilityType+"\x00"), payload...))
	return hex.EncodeToString(sum[:])
}

// newID returns 128 random bits. crypto/rand.Read never returns an error
// (it crashes the program if the system source fails), so there is no
// predictable fallback.
func newID() string {
	bytes := make([]byte, 16)
	_, _ = rand.Read(bytes)
	return hex.EncodeToString(bytes)
}

func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

func bounded(value string, maximum int) string {
	if len(value) <= maximum {
		return value
	}
	return value[:maximum]
}

const authenticationOnlySnapshot = `{"allowed":false,"reason":"authentication_only"}`

// AttestationConsumed reports whether serviceID already authenticated, or was
// allowed, the attestation signerID/jti. A relayed attestation is honored only
// after its relay's own service consumed the inbound attestation it nests.
func (s *Store) AttestationConsumed(ctx context.Context, serviceID, signerID, jti string) (bool, error) {
	var owner, snapshot string
	err := s.db.QueryRowContext(ctx, `SELECT service_id,decision_snapshot FROM request_attestation_replays WHERE signer_id=? AND jti=?`, signerID, jti).Scan(&owner, &snapshot)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if owner == "" || owner != serviceID {
		return false, nil
	}
	if snapshot == authenticationOnlySnapshot {
		return true, nil
	}
	var decision domain.AuthorizationResult
	if err := json.Unmarshal([]byte(snapshot), &decision); err != nil {
		return false, nil
	}
	return decision.Allowed, nil
}

// ClaimAuthentication shares the JTI namespace with authorization so a discovery
// attestation cannot be reused for a different request or an execution decision.
func (s *Store) ClaimAuthentication(ctx context.Context, serviceID, signerID, jti, fingerprint string, expires, now time.Time) (bool, bool, error) {
	result, err := s.db.ExecContext(ctx, `INSERT INTO request_attestation_replays(signer_id,jti,request_fingerprint,decision_snapshot,created_at,expires_at,service_id) VALUES(?,?,?,?,?,?,?) ON CONFLICT(signer_id,jti) DO NOTHING`, signerID, jti, fingerprint, authenticationOnlySnapshot, now.Unix(), expires.Unix(), serviceID)
	if err != nil {
		return false, false, err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return false, false, err
	}
	if count == 1 {
		return false, false, nil
	}
	var previous string
	err = s.db.QueryRowContext(ctx, `SELECT request_fingerprint FROM request_attestation_replays WHERE signer_id=? AND jti=?`, signerID, jti).Scan(&previous)
	return true, previous != fingerprint, err
}
