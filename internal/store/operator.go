package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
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

// A HistoryClause keeps rows whose field is one of Values or, with Exclude,
// none of them. Clauses AND together, including two on the same field.
type HistoryClause struct {
	Field   string
	Values  []string
	Exclude bool
}

// HistoryQuery is the filter and page shared by the operator history
// endpoints. Each Text entry must appear in one of the endpoint's searchable
// columns.
type HistoryQuery struct {
	Clauses   []HistoryClause
	Text      []string
	From      time.Time
	Until     time.Time
	Cursor    string
	Limit     int
	Sort      string
	Direction string
}

type AuthorizationFilter struct{ HistoryQuery }

type RequestFilter struct {
	HistoryQuery
	Now time.Time
}

type AuthorizationPage struct {
	Items      []map[string]any `json:"items"`
	NextCursor string           `json:"next_cursor,omitempty"`
}

var errInvalidFilter = errors.New("invalid_filters")

// where renders the query as SQL conditions over created_at and id. columns
// maps each filterable field to its column expression; text lists the
// expressions free text searches.
func (q HistoryQuery) where(columns map[string]string, text []string) ([]string, []any, error) {
	if q.Limit < 1 || q.Limit > 100 {
		return nil, nil, errors.New("invalid_limit")
	}
	where := []string{"1=1"}
	args := []any{}
	for _, c := range q.Clauses {
		column, ok := columns[c.Field]
		if !ok || len(c.Values) == 0 {
			return nil, nil, errInvalidFilter
		}
		// COALESCE keeps rows with no value (anonymous authorization failures)
		// in "is none of" results.
		condition := "COALESCE(" + column + ",'') IN (?" + strings.Repeat(",?", len(c.Values)-1) + ")"
		if c.Exclude {
			condition = "NOT " + condition
		}
		where = append(where, condition)
		for _, v := range c.Values {
			args = append(args, v)
		}
	}
	for _, t := range q.Text {
		pattern := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(t) + "%"
		matches := make([]string, len(text))
		for i, column := range text {
			matches[i] = "COALESCE(" + column + ",'') LIKE ? ESCAPE '\\'"
			args = append(args, pattern)
		}
		where = append(where, "("+strings.Join(matches, " OR ")+")")
	}
	if !q.From.IsZero() {
		where = append(where, "created_at>=?")
		args = append(args, q.From.Unix())
	}
	if !q.Until.IsZero() {
		where = append(where, "created_at<=?")
		args = append(args, q.Until.Unix())
	}
	if q.Cursor != "" {
		var cursor struct {
			Time int64
			ID   string
		}
		raw, err := base64.RawURLEncoding.DecodeString(q.Cursor)
		if err != nil || json.Unmarshal(raw, &cursor) != nil || cursor.ID == "" {
			return nil, nil, errors.New("invalid_cursor")
		}
		where = append(where, "(created_at<? OR (created_at=? AND id<?))")
		args = append(args, cursor.Time, cursor.Time, cursor.ID)
	}
	return where, args, nil
}

func nextCursor(created int64, id string) string {
	raw, _ := json.Marshal(struct {
		Time int64
		ID   string
	}{created, id})
	return base64.RawURLEncoding.EncodeToString(raw)
}

// orderedHistory keeps sorting in SQL before pagination. The cursor binds its
// boundary to the selected ordering; expressions only come from caller allowlists.
func orderedHistory(q HistoryQuery, columns map[string]string, text []string, sorts map[string]string) ([]string, []any, string, string, error) {
	key := q.Sort
	if key == "" {
		key = "created_at"
	}
	direction := q.Direction
	if direction == "" {
		direction = "desc"
	}
	expression, ok := sorts[key]
	if !ok || (direction != "asc" && direction != "desc") {
		return nil, nil, "", "", errInvalidFilter
	}
	rawCursor := q.Cursor
	q.Cursor = ""
	where, args, err := q.where(columns, text)
	if err != nil {
		return nil, nil, "", "", err
	}
	if rawCursor != "" {
		var cursor struct {
			Key, Direction, Value, ID string
			Time                      int64
		}
		raw, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil || json.Unmarshal(raw, &cursor) != nil || cursor.ID == "" {
			return nil, nil, "", "", errors.New("invalid_cursor")
		}
		if cursor.Key == "" && key == "created_at" && direction == "desc" {
			cursor.Key, cursor.Direction, cursor.Value = key, direction, fmt.Sprintf("%020d", cursor.Time)
		}
		if cursor.Key != key || cursor.Direction != direction {
			return nil, nil, "", "", errors.New("invalid_cursor")
		}
		compare := "<"
		if direction == "asc" {
			compare = ">"
		}
		where = append(where, "("+expression+compare+"? OR ("+expression+"=? AND id"+compare+"?))")
		args = append(args, cursor.Value, cursor.Value, cursor.ID)
	}
	return where, args, expression + " " + direction + ",id " + direction, expression, nil
}
func sortedCursor(q HistoryQuery, value, id string) string {
	key, direction := q.Sort, q.Direction
	if key == "" {
		key = "created_at"
	}
	if direction == "" {
		direction = "desc"
	}
	raw, _ := json.Marshal(struct{ Key, Direction, Value, ID string }{key, direction, value, id})
	return base64.RawURLEncoding.EncodeToString(raw)
}

var authorizationSorts = map[string]string{
	"created_at": "printf('%020d',created_at)", "agent_id": "lower(COALESCE(agent_id,''))", "service_id": "lower(COALESCE((SELECT display_name FROM services WHERE services.id=service_id),service_id,''))",
	"scope": "COALESCE(scope,'')", "decision": "decision", "reason": "reason",
}
var requestSorts = map[string]string{
	"created_at": "printf('%020d',created_at)", "agent_id": "lower(agent_id)", "service_id": "lower(COALESCE((SELECT display_name FROM services WHERE services.id=service_id),service_id))",
	"capability": "lower(COALESCE(NULLIF(json_extract(display_snapshot,'$.display.title'),''),NULLIF(json_extract(display_snapshot,'$.title'),''),canonical_type))", "requested_option": "CASE WHEN kind='release' THEN 'release' ELSE printf('%020d',CASE WHEN json_extract(requested_option,'$.standing') THEN 9223372036854775807 ELSE COALESCE(json_extract(requested_option,'$.ttl_seconds'),0) END) END",
	"purpose": "lower(purpose)", "status": "state", "decided_at": "printf('%020d',COALESCE(decided_at,0))",
}

func (s *Store) AuthorizationHistory(ctx context.Context, f AuthorizationFilter) (AuthorizationPage, error) {
	page := AuthorizationPage{Items: []map[string]any{}}
	where, args, order, expression, err := orderedHistory(f.HistoryQuery, map[string]string{"agent": "agent_id", "service": "service_id", "decision": "decision", "scope": "scope"}, []string{"agent_id", "reason", "grant_id", "correlation_id"}, authorizationSorts)
	if err != nil {
		return page, err
	}
	args = append(args, f.Limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,created_at,COALESCE(service_id,''),COALESCE(agent_id,''),COALESCE(scope,''),decision,reason,COALESCE(grant_id,''),correlation_id,`+expression+` FROM authorization_events WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+` LIMIT ?`, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var lastValue, lastID string
	for rows.Next() {
		var id, service, agent, scope, decision, reason, grant, correlation string
		var created int64
		var sortValue string
		if err := rows.Scan(&id, &created, &service, &agent, &scope, &decision, &reason, &grant, &correlation, &sortValue); err != nil {
			return page, err
		}
		if len(page.Items) == f.Limit {
			page.NextCursor = sortedCursor(f.HistoryQuery, lastValue, lastID)
			break
		}
		page.Items = append(page.Items, map[string]any{"id": id, "created_at": time.Unix(created, 0).UTC(), "service_id": service, "agent_id": agent, "scope": scope, "decision": decision, "reason": reason, "grant_id": grant, "correlation_id": correlation})
		lastValue, lastID = sortValue, id
	}
	return page, rows.Err()
}

// RequestHistory pages through what agents and services have asked for,
// newest first, whatever the outcome: grant requests (kind "access") and
// requests to release a grant early (kind "release"). A pending request past
// its deadline reads as expired before the expiry sweep settles it, and a
// pending release whose grant ended first reads as cancelled. Each row
// reports whether its grant is still active.
func (s *Store) RequestHistory(ctx context.Context, f RequestFilter) (AuthorizationPage, error) {
	page := AuthorizationPage{Items: []map[string]any{}}
	// The display title and summary live in the display snapshot.
	where, args, order, expression, err := orderedHistory(f.HistoryQuery, map[string]string{"agent": "agent_id", "service": "service_id", "status": "state", "kind": "kind"}, []string{"id", "agent_id", "purpose", "canonical_type", "display_snapshot"}, requestSorts)
	if err != nil {
		return page, err
	}
	now := f.Now.Unix()
	args = append([]any{now, now, now, now}, args...)
	args = append(args, f.Limit+1)
	const grantState = `CASE WHEN g.id IS NULL THEN '' WHEN g.revoked_at IS NOT NULL THEN 'revoked' WHEN g.expires_at IS NOT NULL AND g.expires_at<=? THEN 'expired' ELSE 'active' END`
	rows, err := s.db.QueryContext(ctx, `SELECT kind,id,created_at,agent_id,service_id,origin,purpose,canonical_type,display_snapshot,requested_option,state,expires_at,decided_by,decided_at,selected_option,grant_id,grant_state,`+expression+` FROM (
  SELECT 'access' AS kind,r.id,r.created_at,r.agent_id,r.service_id,r.origin,r.purpose,r.canonical_type,r.validation_snapshot AS display_snapshot,r.requested_option,
    CASE WHEN r.status='pending' AND r.expires_at>0 AND r.expires_at<=? THEN 'expired' ELSE r.status END AS state,
    r.expires_at,COALESCE(r.decided_by,'') AS decided_by,r.decided_at,COALESCE(r.selected_option,'') AS selected_option,COALESCE(g.id,'') AS grant_id,
    `+grantState+` AS grant_state
  FROM requests r LEFT JOIN grants g ON g.request_id=r.id
  UNION ALL
  SELECT 'release',rr.id,rr.created_at,rr.agent_id,rr.service_id,rr.requested_by,'',g.canonical_type,g.display_snapshot,'',
    CASE WHEN rr.status='pending' AND (g.revoked_at IS NOT NULL OR (g.expires_at IS NOT NULL AND g.expires_at<=?)) THEN 'cancelled' ELSE rr.status END,
    0,COALESCE(rr.decided_by,''),rr.decided_at,'',g.id,
    `+grantState+`
  FROM grant_release_requests rr JOIN grants g ON g.id=rr.grant_id
) WHERE `+strings.Join(where, " AND ")+` ORDER BY `+order+` LIMIT ?`, args...)
	if err != nil {
		return page, err
	}
	defer rows.Close()
	var lastValue, lastID string
	for rows.Next() {
		var kind, id, agent, service, origin, purpose, capability, display, requested, state, decidedBy, selected, grantID, grantState string
		var created, expires int64
		var sortValue string
		var decided sql.NullInt64
		if err := rows.Scan(&kind, &id, &created, &agent, &service, &origin, &purpose, &capability, &display, &requested, &state, &expires, &decidedBy, &decided, &selected, &grantID, &grantState, &sortValue); err != nil {
			return page, err
		}
		if len(page.Items) == f.Limit {
			page.NextCursor = sortedCursor(f.HistoryQuery, lastValue, lastID)
			break
		}
		row := map[string]any{"kind": kind, "id": id, "created_at": time.Unix(created, 0).UTC(), "agent_id": agent, "service_id": service, "origin": origin, "purpose": purpose, "canonical_type": capability, "status": state, "decided_by": decidedBy, "grant_id": grantID, "grant_state": grantState}
		if kind == "access" {
			var callback domain.ValidationResponse
			_ = json.Unmarshal([]byte(display), &callback)
			row["display"] = callback.Display
			var requestedOption domain.Option
			_ = json.Unmarshal([]byte(requested), &requestedOption)
			row["requested_option"] = requestedOption
		} else {
			// A grant keeps the display alone, not the validation response.
			var grantDisplay domain.Display
			_ = json.Unmarshal([]byte(display), &grantDisplay)
			row["display"] = grantDisplay
		}
		if expires > 0 {
			row["expires_at"] = time.Unix(expires, 0).UTC()
		}
		if decided.Valid {
			row["decided_at"] = time.Unix(decided.Int64, 0).UTC()
		}
		if state == "approved" && selected != "" {
			var selectedOption domain.Option
			if json.Unmarshal([]byte(selected), &selectedOption) == nil {
				row["selected_option"] = selectedOption
			}
		}
		page.Items = append(page.Items, row)
		lastValue, lastID = sortValue, id
	}
	return page, rows.Err()
}

func (s *Store) AgentKeys(ctx context.Context, id string) ([]string, error) {
	keys := []string{}
	rows, err := s.db.QueryContext(ctx, `SELECT public_key FROM agent_keys WHERE agent_id=? AND enabled=1 ORDER BY public_key`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, rows.Err()
}
func (s *Store) ServiceMaterial(ctx context.Context, id string) (config.ServiceConfig, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, `SELECT material FROM operator_registrations WHERE kind='service' AND id=?`, id).Scan(&raw)
	if err != nil {
		return config.ServiceConfig{}, err
	}
	item, _, err := s.decodeServiceMaterial(id, raw)
	return item, err
}

// decodeServiceMaterial opens one service's sealed registration and upgrades
// material sealed before schema 11 (full callback URLs) to its callback
// origin. legacy reports that the stored material still needs resealing.
func (s *Store) decodeServiceMaterial(id, material string) (item config.ServiceConfig, legacy bool, err error) {
	if err := s.decodeMaterial("service", id, material, &item); err != nil {
		return config.ServiceConfig{}, false, err
	}
	legacy, err = item.UpgradeLegacyCallbacks()
	if err != nil {
		return config.ServiceConfig{}, false, err
	}
	if !config.ValidCallbackOrigin(item.CallbackOrigin) {
		return config.ServiceConfig{}, false, fmt.Errorf("service %q registration has no valid callback origin", id)
	}
	return item, legacy, nil
}
func (s *Store) SaveAgent(ctx context.Context, item config.AgentConfig, create bool, actor string, now time.Time) error {
	_, err := s.SaveAgentAs(ctx, item, create, "human", actor, "", now)
	return err
}
func (s *Store) SaveService(ctx context.Context, item config.ServiceConfig, create bool, actor string, now time.Time) error {
	return s.SaveServiceAs(ctx, item, create, "human", actor, 0, now)
}
func (s *Store) SaveServiceAs(ctx context.Context, item config.ServiceConfig, create bool, actorType, actor string, expectedRevision int64, now time.Time) error {
	if !config.ValidCallbackOrigin(item.CallbackOrigin) {
		return errors.New("invalid_callback_origin")
	}
	item.LegacyValidationURL, item.LegacyRevocationURL = "", ""
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Exposing the raw session ID is audited on its own, as it widens what
	// the service learns about a verified principal.
	previousExposeSessionID, previousExposePrincipalOnDenial, previousListAgents := false, false, false
	if !create {
		if err := tx.QueryRowContext(ctx, `SELECT expose_session_id,expose_principal_on_denial,list_agents FROM services WHERE id=?`, item.ID).Scan(&previousExposeSessionID, &previousExposePrincipalOnDenial, &previousListAgents); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	if create {
		_, err = tx.ExecContext(ctx, `INSERT INTO services(id,display_name,enabled,callback_origin,callback_token_hash,expose_session_id,expose_principal_on_denial,list_agents,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)`, item.ID, item.DisplayName, item.Enabled, item.CallbackOrigin, tokenHash(item.ValidationCallbackToken.Value()), item.ExposeSessionID, item.ExposePrincipalOnDenial, item.ListAgents, now.Unix(), now.Unix())
	} else {
		var result sql.Result
		result, err = tx.ExecContext(ctx, `UPDATE services SET display_name=?,enabled=?,callback_origin=?,callback_token_hash=?,expose_session_id=?,expose_principal_on_denial=?,list_agents=?,updated_at=?,callback_last_checked_at=NULL,callback_last_success_at=NULL,callback_last_error='',revision=revision+1 WHERE id=? AND archived_at IS NULL AND (?=0 OR revision=?)`, item.DisplayName, item.Enabled, item.CallbackOrigin, tokenHash(item.ValidationCallbackToken.Value()), item.ExposeSessionID, item.ExposePrincipalOnDenial, item.ListAgents, now.Unix(), item.ID, expectedRevision, expectedRevision)
		if err == nil {
			n, _ := result.RowsAffected()
			if n != 1 {
				return ErrServiceConflict
			}
		}
	}
	if err != nil {
		return err
	}
	if err = serviceCredentialsFreeOfReadersTx(ctx, tx, item); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE service_tokens SET enabled=0 WHERE service_id=?`, item.ID); err != nil {
		return err
	}
	for _, token := range item.ServiceTokens {
		result, err := tx.ExecContext(ctx, `INSERT INTO service_tokens(id,service_id,token_hash,enabled,created_at) VALUES(?,?,?,1,?) ON CONFLICT(token_hash) DO UPDATE SET enabled=1 WHERE service_tokens.service_id=excluded.service_id`, newID(), item.ID, tokenHash(token.Value()), now.Unix())
		if err != nil {
			return err
		}
		n, _ := result.RowsAffected()
		if n != 1 {
			return errors.New("token_ownership_conflict")
		}
	}
	if err = s.saveMaterialAs(ctx, tx, "service", item.ID, item, actorType, actor, now); err != nil {
		return err
	}
	if item.ExposeSessionID != previousExposeSessionID {
		if err := insertAuditTx(ctx, tx, now, "service.session_id_exposure_changed", actorType, actor, "service", item.ID, map[string]any{"expose_session_id": item.ExposeSessionID}); err != nil {
			return err
		}
	}
	if item.ExposePrincipalOnDenial != previousExposePrincipalOnDenial {
		if err := insertAuditTx(ctx, tx, now, "service.principal_on_denial_exposure_changed", actorType, actor, "service", item.ID, map[string]any{"expose_principal_on_denial": item.ExposePrincipalOnDenial}); err != nil {
			return err
		}
	}
	// Reading the agent list is its own permission, so it is audited on its own.
	if item.ListAgents != previousListAgents {
		if err := insertAuditTx(ctx, tx, now, "service.agent_list_permission_changed", actorType, actor, "service", item.ID, map[string]any{"list_agents": item.ListAgents}); err != nil {
			return err
		}
	}
	return tx.Commit()
}
func (s *Store) saveMaterial(ctx context.Context, tx *sql.Tx, kind, id string, item any, actor string, now time.Time) error {
	return s.saveMaterialAs(ctx, tx, kind, id, item, "human", actor, now)
}

func (s *Store) saveMaterialAs(ctx context.Context, tx *sql.Tx, kind, id string, item any, actorKind, actor string, now time.Time) error {
	if err := s.sealMaterialTx(ctx, tx, kind, id, item); err != nil {
		return err
	}
	return insertAuditTx(ctx, tx, now, kind+".registration_saved", actorKind, actor, kind, id, map[string]any{})
}

// sealMaterialTx writes registration material, sealing service material, and
// records nothing else.
func (s *Store) sealMaterialTx(ctx context.Context, tx *sql.Tx, kind, id string, item any) error {
	raw, err := json.Marshal(item)
	if err != nil {
		return err
	}
	if kind == "service" {
		aead, err := s.registrationCipher()
		if err != nil {
			return err
		}
		nonce := make([]byte, aead.NonceSize())
		if _, err := rand.Read(nonce); err != nil {
			return err
		}
		raw = []byte(base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, raw, []byte(kind+":"+id))))
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO operator_registrations(kind,id,material) VALUES(?,?,?) ON CONFLICT(kind,id) DO UPDATE SET material=excluded.material`, kind, id, string(raw))
	return err
}

func (s *Store) registrationCipher() (cipher.AEAD, error) {
	if len(s.registrationKey) != 32 {
		return nil, errors.New("registration_encryption_key_unavailable")
	}
	block, err := aes.NewCipher(s.registrationKey)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
func (s *Store) decodeMaterial(kind, id, material string, target any) error {
	raw := []byte(material)
	if kind == "service" {
		aead, err := s.registrationCipher()
		if err != nil {
			return err
		}
		sealed, err := base64.RawURLEncoding.DecodeString(material)
		if err != nil || len(sealed) < aead.NonceSize() {
			return errors.New("invalid_registration_material")
		}
		raw, err = aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte(kind+":"+id))
		if err != nil {
			return errors.New("invalid_registration_material")
		}
	}
	return json.Unmarshal(raw, target)
}

// Reasons DeleteAgent refuses; each is also the API error code.
var (
	ErrAgentEnabled         = errors.New("agent_enabled")
	ErrAgentHasActiveGrants = errors.New("agent_has_active_grants")
	ErrAgentHasPending      = errors.New("agent_has_pending_requests")
)

// DeleteAgent removes a disabled registered agent with nothing live: no
// unexpired grant and no pending request. Its keys, registration material,
// and settled request, grant, and release history go with it, since those
// rows reference the agent. Authorization events keep their agent ID and
// age out on their own; the audit log records the deletion.
func (s *Store) DeleteAgent(ctx context.Context, id, actor string, now time.Time) error {
	return s.DeleteAgentAs(ctx, id, "human", actor, "", now)
}

// DeleteAgentAs is DeleteAgent for a human operator or a management agent; a
// non-empty expectedETag must match the agent's current state.
func (s *Store) DeleteAgentAs(ctx context.Context, id, actorType, actor, expectedETag string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var enabled bool
	// Issuer principals (dotted IDs) are never deleted: their row is what
	// keeps a disabled principal disabled.
	if err := tx.QueryRowContext(ctx, `SELECT enabled FROM agents WHERE id=? AND instr(id,'.')=0`, id).Scan(&enabled); errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	if enabled {
		return ErrAgentEnabled
	}
	if err := checkAgentETag(ctx, tx, id, expectedETag); err != nil {
		return err
	}
	var live int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM grants WHERE agent_id=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>?)`, id, now.Unix()).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrAgentHasActiveGrants
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM requests WHERE agent_id=? AND status='pending' AND (expires_at=0 OR expires_at>?)`, id, now.Unix()).Scan(&live); err != nil {
		return err
	}
	if live > 0 {
		return ErrAgentHasPending
	}
	removed := map[string]any{}
	for _, step := range []struct{ name, query string }{
		{"revocation_notifications", `DELETE FROM grant_revocation_notifications WHERE grant_id IN (SELECT id FROM grants WHERE agent_id=?)`},
		{"release_requests", `DELETE FROM grant_release_requests WHERE agent_id=?`},
		{"grants", `DELETE FROM grants WHERE agent_id=?`},
		{"channel_notifications", `DELETE FROM channel_notifications WHERE request_id IN (SELECT id FROM requests WHERE agent_id=?)`},
		{"requests", `DELETE FROM requests WHERE agent_id=?`},
		{"keys", `DELETE FROM agent_keys WHERE agent_id=?`},
		{"registration", `DELETE FROM operator_registrations WHERE kind='agent' AND id=?`},
		{"agent", `DELETE FROM agents WHERE id=?`},
	} {
		result, err := tx.ExecContext(ctx, step.query, id)
		if err != nil {
			return fmt.Errorf("delete agent %s: %w", step.name, err)
		}
		n, _ := result.RowsAffected()
		removed[step.name] = n
	}
	if err := insertAuditTx(ctx, tx, now, "agent.deleted", actorType, actor, "agent", id, removed); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.refreshAgents(ctx)
}
