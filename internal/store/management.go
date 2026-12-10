package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

var (
	ErrServiceConflict        = errors.New("service_revision_conflict_or_archived")
	ErrServiceEnabled         = errors.New("service_enabled")
	ErrServiceHasActiveGrants = errors.New("service_has_active_grants")
	ErrServiceHasPending      = errors.New("service_has_pending_requests")
	// ErrServiceRevocationsUndelivered refuses deleting a service while a
	// destination has not yet been told that its identity's grant was revoked.
	ErrServiceRevocationsUndelivered = errors.New("service_revocations_undelivered")
)

func (s *Store) migrateServiceLifecycle(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, column := range []struct{ name, definition string }{{"archived_at", "INTEGER"}, {"revision", "INTEGER NOT NULL DEFAULT 1"}} {
		var found int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name=?`, column.name).Scan(&found); err != nil {
			return err
		}
		if found == 0 {
			if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN `+column.name+` `+column.definition); err != nil {
				return err
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=10`); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateCallbackOrigin (schema 11) replaces the stored per-service
// validation_url and revocation_url with one callback_origin, from which both
// callback URLs are derived. Each existing row's origin is the scheme and host
// (with any non-default port) of its validation_url; the path, query, and the
// revocation_url are discarded, and both legacy columns are dropped. The old
// URLs are kept in one audit event per service. It runs in one transaction
// and only touches what is still legacy, so a repeated or interrupted run is
// safe.
func (s *Store) migrateCallbackOrigin(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	column := func(name string) (bool, error) {
		var found int
		err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name=?`, name).Scan(&found)
		return found == 1, err
	}
	hasOrigin, err := column("callback_origin")
	if err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	hasValidation, err := column("validation_url")
	if err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	hasRevocation, err := column("revocation_url")
	if err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	if !hasOrigin {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN callback_origin TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sqlite services callback_origin: %w", err)
		}
	}
	if hasValidation {
		revocation := `''`
		if hasRevocation {
			revocation = `revocation_url`
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,validation_url,`+revocation+` FROM services WHERE callback_origin='' ORDER BY id`)
		if err != nil {
			return fmt.Errorf("read sqlite services callback URLs: %w", err)
		}
		type legacyService struct{ id, validationURL, revocationURL string }
		var legacy []legacyService
		for rows.Next() {
			var item legacyService
			if err := rows.Scan(&item.id, &item.validationURL, &item.revocationURL); err != nil {
				rows.Close()
				return err
			}
			legacy = append(legacy, item)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, item := range legacy {
			origin, err := config.CallbackOriginFromURL(item.validationURL)
			if err != nil {
				return fmt.Errorf("migrate sqlite service %q callback origin: %w", item.id, err)
			}
			if _, err := tx.ExecContext(ctx, `UPDATE services SET callback_origin=? WHERE id=?`, origin, item.id); err != nil {
				return fmt.Errorf("migrate sqlite service %q callback origin: %w", item.id, err)
			}
			if err := insertAuditTx(ctx, tx, now, "service.callback_origin_migrated", "system", "nebartva", "service", item.id, map[string]any{"callback_origin": origin, "previous_validation_url": item.validationURL, "previous_revocation_url": item.revocationURL}); err != nil {
				return err
			}
		}
	}
	var missing int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM services WHERE callback_origin=''`).Scan(&missing); err != nil {
		return err
	}
	if missing != 0 {
		return fmt.Errorf("migrate sqlite services callback_origin: %d services have no callback origin", missing)
	}
	if hasRevocation {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services DROP COLUMN revocation_url`); err != nil {
			return fmt.Errorf("drop sqlite services revocation_url: %w", err)
		}
	}
	if hasValidation {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services DROP COLUMN validation_url`); err != nil {
			return fmt.Errorf("drop sqlite services validation_url: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=11`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// migrateExposeSessionID (schema 12) adds services.expose_session_id, the
// registration flag that lets a service ask for the raw session ID in a
// verified principal. Every existing service keeps it off; fresh databases
// already have the column.
func (s *Store) migrateExposeSessionID(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var found int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='expose_session_id'`).Scan(&found); err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	if found == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN expose_session_id INTEGER NOT NULL DEFAULT 0 CHECK (expose_session_id IN (0,1))`); err != nil {
			return fmt.Errorf("migrate sqlite services expose_session_id: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=12`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// migrateListAgents (schema 14) adds services.list_agents, the registration
// flag that lets a resource service read the registered agent IDs through
// GET /v1/agents. Every existing service keeps it off; fresh databases already
// have the column.
func (s *Store) migrateListAgents(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var found int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='list_agents'`).Scan(&found); err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	if found == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN list_agents INTEGER NOT NULL DEFAULT 0 CHECK (list_agents IN (0,1))`); err != nil {
			return fmt.Errorf("migrate sqlite services list_agents: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=14`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// migrateExposePrincipalOnDenial (schema 13) adds
// services.expose_principal_on_denial, the registration flag that lets a relay
// service ask for the verified principal on denials too. Every existing
// service keeps it off; fresh databases already have the column.
func (s *Store) migrateExposePrincipalOnDenial(ctx context.Context) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var found int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('services') WHERE name='expose_principal_on_denial'`).Scan(&found); err != nil {
		return fmt.Errorf("inspect sqlite services schema: %w", err)
	}
	if found == 0 {
		if _, err := tx.ExecContext(ctx, `ALTER TABLE services ADD COLUMN expose_principal_on_denial INTEGER NOT NULL DEFAULT 0 CHECK (expose_principal_on_denial IN (0,1))`); err != nil {
			return fmt.Errorf("migrate sqlite services expose_principal_on_denial: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `PRAGMA user_version=13`); err != nil {
		return fmt.Errorf("record sqlite schema version: %w", err)
	}
	return tx.Commit()
}

// EnsureManagementService installs the built-in resource once, without changing
// subsequent operator state or credentials. Its callback origin is always the
// origin of publicOrigin: an existing registration whose origin differs is
// moved to it. It is called only by the daemon, after Bootstrap.
func (s *Store) EnsureManagementService(ctx context.Context, publicOrigin string, now time.Time) error {
	origin, err := config.CallbackOriginFromURL(publicOrigin)
	if err != nil {
		return err
	}
	var exists bool
	if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM services WHERE id=?)`, domain.ManagementServiceID).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return s.deriveManagementOrigin(ctx, origin, now)
	}
	secret := func() (config.Secret, error) {
		var b [32]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return config.Secret(base64.RawURLEncoding.EncodeToString(b[:])), nil
	}
	token, err := secret()
	if err != nil {
		return err
	}
	callback, err := secret()
	if err != nil {
		return err
	}
	return s.SaveServiceAs(ctx, config.ServiceConfig{ID: domain.ManagementServiceID, DisplayName: "Nebartva Management", Enabled: true, ServiceTokens: []config.Secret{token}, CallbackOrigin: origin, ValidationCallbackToken: callback}, true, "system", "nebartva", 0, now)
}

// deriveManagementOrigin points an existing management registration at
// Nebartva's own origin, leaving every other setting and credential alone.
func (s *Store) deriveManagementOrigin(ctx context.Context, origin string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current, raw string
	if err := tx.QueryRowContext(ctx, `SELECT s.callback_origin,r.material FROM services s JOIN operator_registrations r ON r.kind='service' AND r.id=s.id WHERE s.id=?`, domain.ManagementServiceID).Scan(&current, &raw); err != nil {
		return err
	}
	material, _, err := s.decodeServiceMaterial(domain.ManagementServiceID, raw)
	if err != nil {
		return err
	}
	if current == origin && material.CallbackOrigin == origin {
		return nil
	}
	material.CallbackOrigin = origin
	if _, err := tx.ExecContext(ctx, `UPDATE services SET callback_origin=?,updated_at=?,callback_last_checked_at=NULL,callback_last_success_at=NULL,callback_last_error='' WHERE id=?`, origin, now.Unix(), domain.ManagementServiceID); err != nil {
		return err
	}
	if err := s.sealMaterialTx(ctx, tx, "service", domain.ManagementServiceID, material); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "service.callback_origin_derived", "system", "nebartva", "service", domain.ManagementServiceID, map[string]any{"callback_origin": origin, "previous_callback_origin": current}); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ManagementCallbackCredential(ctx context.Context, token string) bool {
	var found bool
	err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM services WHERE id=? AND enabled=1 AND archived_at IS NULL AND callback_token_hash=?)`, domain.ManagementServiceID, tokenHash(token)).Scan(&found)
	return err == nil && found && token != ""
}

type ServiceRegistration struct {
	ID              string `json:"id"`
	DisplayName     string `json:"display_name"`
	Enabled         bool   `json:"enabled"`
	CallbackOrigin  string `json:"callback_origin"`
	ValidationURL   string `json:"validation_url"`
	RevocationURL   string `json:"revocation_url"`
	ExposeSessionID bool   `json:"expose_session_id"`
	// ExposePrincipalOnDenial is the include_principal_on_denial permission.
	ExposePrincipalOnDenial bool `json:"expose_principal_on_denial"`
	// ListAgents permits GET /v1/agents for this service.
	ListAgents       bool       `json:"list_agents"`
	ActiveTokenCount int        `json:"active_token_count"`
	Revision         int64      `json:"revision"`
	ArchivedAt       *time.Time `json:"archived_at"`
}

const serviceRegistrationSelect = `SELECT s.id,s.display_name,s.enabled,s.callback_origin,s.expose_session_id,s.expose_principal_on_denial,s.list_agents,(SELECT COUNT(*) FROM service_tokens t WHERE t.service_id=s.id AND t.enabled=1),s.revision,s.archived_at FROM services s`

func scanServiceRegistration(row interface{ Scan(...any) error }) (ServiceRegistration, error) {
	var item ServiceRegistration
	var archived sql.NullInt64
	err := row.Scan(&item.ID, &item.DisplayName, &item.Enabled, &item.CallbackOrigin, &item.ExposeSessionID, &item.ExposePrincipalOnDenial, &item.ListAgents, &item.ActiveTokenCount, &item.Revision, &archived)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrNotFound
	}
	// The callback URLs are derived, read-only views of the origin.
	item.ValidationURL = config.ValidationCallbackURL(item.CallbackOrigin)
	item.RevocationURL = config.RevocationCallbackURL(item.CallbackOrigin)
	if archived.Valid {
		at := time.Unix(archived.Int64, 0).UTC()
		item.ArchivedAt = &at
	}
	return item, err
}
func (s *Store) ServiceRegistration(ctx context.Context, id string) (ServiceRegistration, error) {
	return scanServiceRegistration(s.db.QueryRowContext(ctx, serviceRegistrationSelect+` WHERE s.id=?`, id))
}
func (s *Store) ServiceRegistrations(ctx context.Context, q HistoryQuery) (AuthorizationPage, error) {
	// Use the same stable time/id cursor as the audit APIs.
	where, args, err := q.where(map[string]string{"service": "id", "enabled": "enabled", "archived": "archived"}, []string{"id", "display_name"})
	if err != nil {
		return AuthorizationPage{}, err
	}
	args = append(args, q.Limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,display_name,enabled,callback_origin,expose_session_id,expose_principal_on_denial,list_agents,revision,archived_at,active_token_count,created_at FROM (SELECT s.*,(archived_at IS NOT NULL) AS archived,(SELECT COUNT(*) FROM service_tokens t WHERE t.service_id=s.id AND t.enabled=1) AS active_token_count FROM services s) WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		return AuthorizationPage{}, err
	}
	defer rows.Close()
	page := AuthorizationPage{Items: []map[string]any{}}
	var lastAt int64
	var lastID string
	for rows.Next() {
		var id, name, origin string
		var enabled, exposeSessionID, exposePrincipalOnDenial, listAgents bool
		var revision, created int64
		var archived sql.NullInt64
		var tokens int
		if err := rows.Scan(&id, &name, &enabled, &origin, &exposeSessionID, &exposePrincipalOnDenial, &listAgents, &revision, &archived, &tokens, &created); err != nil {
			return page, err
		}
		if len(page.Items) == q.Limit {
			page.NextCursor = nextCursor(lastAt, lastID)
			break
		}
		var archivedAt any
		if archived.Valid {
			archivedAt = time.Unix(archived.Int64, 0).UTC()
		}
		page.Items = append(page.Items, map[string]any{"id": id, "display_name": name, "enabled": enabled, "callback_origin": origin, "validation_url": config.ValidationCallbackURL(origin), "revocation_url": config.RevocationCallbackURL(origin), "expose_session_id": exposeSessionID, "expose_principal_on_denial": exposePrincipalOnDenial, "list_agents": listAgents, "revision": revision, "archived_at": archivedAt, "active_token_count": tokens})
		lastAt, lastID = created, id
	}
	return page, rows.Err()
}
func (s *Store) SetServiceEnabledAs(ctx context.Context, id string, enabled bool, actorType, actor string, revision int64, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE services SET enabled=?,updated_at=?,revision=revision+1 WHERE id=? AND archived_at IS NULL AND (?=0 OR revision=?)`, enabled, now.Unix(), id, revision, revision)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrServiceConflict
	}
	if err := insertAuditTx(ctx, tx, now, "service.state_changed", actorType, actor, "service", id, map[string]any{"enabled": enabled}); err != nil {
		return err
	}
	return tx.Commit()
}

// ManagementSelector requires an explicit choice before a bulk mutation.
// An empty selector must never mean every grant or request.
type ManagementSelector struct {
	ID        string `json:"id,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	ServiceID string `json:"service_id,omitempty"`
	All       bool   `json:"all,omitempty"`
}

func (sel ManagementSelector) where() (string, []any, error) {
	if sel.All {
		if sel.ID != "" || sel.AgentID != "" || sel.ServiceID != "" {
			return "", nil, errors.New("selector_invalid")
		}
		return "1=1", nil, nil
	}
	clauses := []string{}
	args := []any{}
	for _, f := range []struct{ column, value string }{{"id", sel.ID}, {"agent_id", sel.AgentID}, {"service_id", sel.ServiceID}} {
		if f.value != "" {
			if len(f.value) > 128 {
				return "", nil, errors.New("selector_invalid")
			}
			clauses = append(clauses, f.column+"=?")
			args = append(args, f.value)
		}
	}
	if len(clauses) == 0 {
		return "", nil, errors.New("selector_required")
	}
	return strings.Join(clauses, " AND "), args, nil
}
func revokeGrantsTx(ctx context.Context, tx *sql.Tx, sel ManagementSelector, actorType, actor, reason string, now time.Time) (int, error) {
	where, args, err := sel.where()
	if err != nil {
		return 0, err
	}
	args = append(args, now.Unix())
	rows, err := tx.QueryContext(ctx, `SELECT id FROM grants WHERE `+where+` AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?) ORDER BY id`, args...)
	if err != nil {
		return 0, err
	}
	ids := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()
	for _, id := range ids {
		if err := revokeGrantTx(ctx, tx, id, actorType, actor, reason, now); err != nil {
			return 0, err
		}
	}
	return len(ids), nil
}
func (s *Store) RevokeGrants(ctx context.Context, sel ManagementSelector, actor, reason string, now time.Time) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n, err := revokeGrantsTx(ctx, tx, sel, "agent", actor, reason, now)
	if err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

type DeniedRequests struct {
	Requests []domain.Request
	Releases []domain.GrantReleaseRequest
}

func denyRequestsTx(ctx context.Context, tx *sql.Tx, sel ManagementSelector, kind, actor, reason string, now time.Time) (DeniedRequests, error) {
	var denied DeniedRequests
	where, args, err := sel.where()
	if err != nil {
		return denied, err
	}
	if kind != "access" && kind != "release" && kind != "all" {
		return denied, errors.New("request_kind_invalid")
	}
	if kind == "access" || kind == "all" {
		rows, err := tx.QueryContext(ctx, `SELECT id FROM requests WHERE `+where+` AND status='pending' AND (expires_at=0 OR expires_at>?) ORDER BY id`, append(args, now.Unix())...)
		if err != nil {
			return denied, err
		}
		ids := []string{}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return denied, err
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return denied, err
		}
		rows.Close()
		for _, id := range ids {
			request, err := scanRequest(tx.QueryRowContext(ctx, requestSelect+` WHERE r.id=?`, id))
			if err != nil {
				return denied, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE requests SET status='denied',notification_state='settled',decided_by=?,decided_at=? WHERE id=? AND status='pending'`, actor, now.Unix(), id); err != nil {
				return denied, err
			}
			if err := insertAuditTx(ctx, tx, now, "request.denied", "agent", actor, "request", id, map[string]any{"reason": bounded(reason, 500)}); err != nil {
				return denied, err
			}
			request.Status = "denied"
			denied.Requests = append(denied.Requests, request)
		}
	}
	if kind == "release" || kind == "all" {
		rows, err := tx.QueryContext(ctx, `SELECT id,grant_id FROM grant_release_requests WHERE `+where+` AND status='pending' ORDER BY id`, args...)
		if err != nil {
			return denied, err
		}
		type pair struct{ id, grant string }
		ids := []pair{}
		for rows.Next() {
			var p pair
			if err := rows.Scan(&p.id, &p.grant); err != nil {
				rows.Close()
				return denied, err
			}
			ids = append(ids, p)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return denied, err
		}
		rows.Close()
		for _, p := range ids {
			release, err := scanReleaseRequest(tx.QueryRowContext(ctx, releaseRequestSelect+` WHERE rr.id=?`, p.id))
			if err != nil {
				return denied, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE grant_release_requests SET status='denied',notification_state='settled',decided_by=?,decided_at=? WHERE id=? AND status='pending'`, actor, now.Unix(), p.id); err != nil {
				return denied, err
			}
			if err := insertAuditTx(ctx, tx, now, "grant.release_denied", "agent", actor, "grant", p.grant, map[string]any{"release_request_id": p.id, "reason": bounded(reason, 500)}); err != nil {
				return denied, err
			}
			release.Status = "denied"
			denied.Releases = append(denied.Releases, release)
		}
	}
	return denied, nil
}
func (s *Store) DenyRequests(ctx context.Context, sel ManagementSelector, kind, actor, reason string, now time.Time) (DeniedRequests, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeniedRequests{}, err
	}
	defer tx.Rollback()
	denied, err := denyRequestsTx(ctx, tx, sel, kind, actor, reason, now)
	if err != nil {
		return denied, err
	}
	return denied, tx.Commit()
}

func (s *Store) ArchiveService(ctx context.Context, id string, revision int64, actor string, now time.Time) (DeniedRequests, int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return DeniedRequests{}, 0, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE services SET enabled=0,archived_at=?,updated_at=?,revision=revision+1 WHERE id=? AND archived_at IS NULL AND revision=?`, now.Unix(), now.Unix(), id, revision)
	if err != nil {
		return DeniedRequests{}, 0, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return DeniedRequests{}, 0, ErrServiceConflict
	}
	if _, err := tx.ExecContext(ctx, `UPDATE service_tokens SET enabled=0 WHERE service_id=?`, id); err != nil {
		return DeniedRequests{}, 0, err
	}
	denied, err := denyRequestsTx(ctx, tx, ManagementSelector{ServiceID: id}, "all", actor, "service_archived", now)
	if err != nil {
		return denied, 0, err
	}
	n, err := revokeGrantsTx(ctx, tx, ManagementSelector{ServiceID: id}, "agent", actor, "service_archived", now)
	if err != nil {
		return denied, 0, err
	}
	// Its service identity stops too: disabled, and everything it holds at
	// other services revoked or denied.
	identityID := "service." + id
	if result, err := tx.ExecContext(ctx, `UPDATE service_identities SET enabled=0,updated_at=? WHERE id=?`, now.Unix(), identityID); err != nil {
		return denied, 0, err
	} else if changed, _ := result.RowsAffected(); changed == 1 {
		held, err := denyRequestsTx(ctx, tx, ManagementSelector{AgentID: identityID}, "all", actor, "service_archived", now)
		if err != nil {
			return denied, 0, err
		}
		denied.Requests = append(denied.Requests, held.Requests...)
		denied.Releases = append(denied.Releases, held.Releases...)
		revoked, err := revokeGrantsTx(ctx, tx, ManagementSelector{AgentID: identityID}, "agent", actor, "service_archived", now)
		if err != nil {
			return denied, 0, err
		}
		n += revoked
	}
	if err := insertAuditTx(ctx, tx, now, "service.archived", "agent", actor, "service", id, map[string]any{"revoked_grants": n, "denied_requests": len(denied.Requests), "denied_releases": len(denied.Releases)}); err != nil {
		return denied, 0, err
	}
	return denied, n, tx.Commit()
}
func (s *Store) DeleteService(ctx context.Context, id string, revision int64, actor string, now time.Time) error {
	return s.DeleteServiceAs(ctx, id, revision, "agent", actor, now)
}

func (s *Store) DeleteServiceAs(ctx context.Context, id string, revision int64, actorType, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled bool
	var storedRevision int64
	if err := tx.QueryRowContext(ctx, `SELECT enabled,revision FROM services WHERE id=?`, id).Scan(&enabled, &storedRevision); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if storedRevision != revision {
		return ErrServiceConflict
	}
	if enabled {
		return ErrServiceEnabled
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM grants WHERE service_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, id, now.Unix()).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrServiceHasActiveGrants
	}
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM requests WHERE service_id=? AND status='pending' AND (expires_at=0 OR expires_at>?))+(SELECT COUNT(*) FROM grant_release_requests WHERE service_id=? AND status='pending')`, id, now.Unix(), id).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrServiceHasPending
	}
	// Its service identity goes first, and only when it holds nothing live.
	identityID := "service." + id
	if err := tx.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM grants WHERE agent_id=? AND owner_kind='service' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?))+(SELECT COUNT(*) FROM requests WHERE agent_id=? AND owner_kind='service' AND status='pending' AND (expires_at=0 OR expires_at>?))`, identityID, now.Unix(), identityID, now.Unix()).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrServiceIdentityActive
	}
	// Archiving revoked the identity's grants at other services; deleting
	// would drop the outbox rows that still have to reach them.
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM grant_revocation_notifications n JOIN grants g ON g.id=n.grant_id WHERE g.owner_kind='service' AND g.agent_id=? AND n.state IN ('pending','failed')`, identityID).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrServiceRevocationsUndelivered
	}
	removed := map[string]any{}
	for _, step := range []struct{ name, sql string }{
		{"identity_release_requests", `DELETE FROM grant_release_requests WHERE owner_kind='service' AND agent_id='service.'||?`},
		{"identity_revocation_notifications", `DELETE FROM grant_revocation_notifications WHERE grant_id IN (SELECT id FROM grants WHERE owner_kind='service' AND agent_id='service.'||?)`},
		{"identity_grants", `DELETE FROM grants WHERE owner_kind='service' AND agent_id='service.'||?`},
		{"identity_channel_notifications", `DELETE FROM channel_notifications WHERE request_id IN (SELECT id FROM requests WHERE owner_kind='service' AND agent_id='service.'||?)`},
		{"identity_requests", `DELETE FROM requests WHERE owner_kind='service' AND agent_id='service.'||?`},
		{"identity_keys", `DELETE FROM service_identity_keys WHERE identity_id='service.'||?`},
		{"identity", `DELETE FROM service_identities WHERE id='service.'||?`},
		{"revocation_notifications", `DELETE FROM grant_revocation_notifications WHERE service_id=?`},
		{"release_requests", `DELETE FROM grant_release_requests WHERE service_id=?`},
		{"grants", `DELETE FROM grants WHERE service_id=?`},
		{"channel_notifications", `DELETE FROM channel_notifications WHERE request_id IN (SELECT id FROM requests WHERE service_id=?)`},
		{"requests", `DELETE FROM requests WHERE service_id=?`},
		{"replays", `DELETE FROM request_attestation_replays WHERE service_id=?`},
		{"tokens", `DELETE FROM service_tokens WHERE service_id=?`},
		{"registration", `DELETE FROM operator_registrations WHERE kind='service' AND id=?`},
		{"service", `DELETE FROM services WHERE id=?`},
	} {
		result, err := tx.ExecContext(ctx, step.sql, id)
		if err != nil {
			return err
		}
		removed[step.name], _ = result.RowsAffected()
	}
	if err := insertAuditTx(ctx, tx, now, "service.deleted", actorType, actor, "service", id, removed); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) AuditHistory(ctx context.Context, q HistoryQuery) (AuthorizationPage, error) {
	where, args, err := q.where(map[string]string{"event": "event_type", "actor": "actor_id", "actor_type": "actor_type", "object": "object_id", "object_type": "object_type"}, []string{"event_type", "actor_id", "object_id"})
	if err != nil {
		return AuthorizationPage{}, err
	}
	args = append(args, q.Limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,created_at,event_type,actor_type,actor_id,object_type,object_id,metadata FROM audit_events WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		return AuthorizationPage{}, err
	}
	defer rows.Close()
	page := AuthorizationPage{Items: []map[string]any{}}
	var lastAt int64
	var lastID string
	for rows.Next() {
		var id, event, actorType, actor, objectType, object, metadata string
		var at int64
		if err := rows.Scan(&id, &at, &event, &actorType, &actor, &objectType, &object, &metadata); err != nil {
			return page, err
		}
		if len(page.Items) == q.Limit {
			page.NextCursor = nextCursor(lastAt, lastID)
			break
		}
		page.Items = append(page.Items, map[string]any{"id": id, "created_at": time.Unix(at, 0).UTC(), "event_type": event, "actor_type": actorType, "actor_id": actor, "object_type": objectType, "object_id": object, "metadata": json.RawMessage(metadata)})
		lastAt, lastID = at, id
	}
	return page, rows.Err()
}
func (s *Store) GrantHistory(ctx context.Context, q HistoryQuery, now time.Time) (AuthorizationPage, error) {
	where, args, err := q.where(map[string]string{"agent": "agent_id", "service": "service_id", "scope": "scope", "status": "status"}, []string{"agent_id", "service_id", "canonical_type"})
	if err != nil {
		return AuthorizationPage{}, err
	}
	args = append([]any{now.Unix()}, args...)
	args = append(args, q.Limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,created_at,agent_id,service_id,scope,canonical_type,canonical_payload,expires_at,revoked_at FROM (SELECT *,starts_at AS created_at,CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at IS NOT NULL AND expires_at<=? THEN 'expired' ELSE 'active' END AS status FROM grants) WHERE `+strings.Join(where, " AND ")+` ORDER BY created_at DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		return AuthorizationPage{}, err
	}
	defer rows.Close()
	page := AuthorizationPage{Items: []map[string]any{}}
	var lastAt int64
	var lastID string
	for rows.Next() {
		var id, agent, service, scope, capability, payload string
		var at int64
		var expires, revoked sql.NullInt64
		if err := rows.Scan(&id, &at, &agent, &service, &scope, &capability, &payload, &expires, &revoked); err != nil {
			return page, err
		}
		if len(page.Items) == q.Limit {
			page.NextCursor = nextCursor(lastAt, lastID)
			break
		}
		row := map[string]any{"id": id, "created_at": time.Unix(at, 0).UTC(), "agent_id": agent, "service_id": service, "scope": scope, "canonical_type": capability, "canonical_payload": json.RawMessage(payload), "status": "active"}
		if revoked.Valid {
			row["revoked_at"] = time.Unix(revoked.Int64, 0).UTC()
			row["status"] = "revoked"
		} else if expires.Valid && expires.Int64 <= now.Unix() {
			row["status"] = "expired"
		}
		if expires.Valid {
			row["expires_at"] = time.Unix(expires.Int64, 0).UTC()
		}
		page.Items = append(page.Items, row)
		lastAt, lastID = at, id
	}
	return page, rows.Err()
}

func serviceAvailableTx(ctx context.Context, q grantQuerier, id string) error {
	var enabled bool
	if err := q.QueryRowContext(ctx, `SELECT enabled FROM services WHERE id=? AND archived_at IS NULL`, id).Scan(&enabled); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if !enabled {
		return ErrServiceDisabled
	}
	return nil
}
