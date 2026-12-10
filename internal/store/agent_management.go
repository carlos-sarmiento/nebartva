package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

// Agent registration errors; each is also the management API error code.
var (
	ErrAgentExists   = errors.New("agent_exists")
	ErrAgentConflict = errors.New("agent_etag_conflict")
)

// AgentRegistration is one registered (keyed) agent as management reads it.
// Public keys are not secret. ETag is a fingerprint of the enabled flag and
// the active key set; pass it back as expected_etag so a change made against
// a stale read is refused.
type AgentRegistration struct {
	ID         string    `json:"id"`
	Enabled    bool      `json:"enabled"`
	PublicKeys []string  `json:"public_keys"`
	ETag       string    `json:"etag"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// AgentETag fingerprints the security-relevant state of an agent: whether it
// is enabled and which keys may sign for it, independent of key order.
func AgentETag(enabled bool, keys []string) string {
	sorted := slices.Clone(keys)
	slices.Sort(sorted)
	state := "0"
	if enabled {
		state = "1"
	}
	sum := sha256.Sum256([]byte(state + "\n" + strings.Join(sorted, "\n")))
	return base64.RawURLEncoding.EncodeToString(sum[:18])
}

type agentQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

// agentRegistrationTx reads one registered agent. Issuer principals (dotted
// IDs) are not registrations: they have no keys of their own.
func agentRegistrationTx(ctx context.Context, q agentQuerier, id string) (AgentRegistration, error) {
	item := AgentRegistration{ID: id, PublicKeys: []string{}}
	var created, updated int64
	err := q.QueryRowContext(ctx, `SELECT enabled,created_at,updated_at FROM agents WHERE id=? AND instr(id,'.')=0`, id).Scan(&item.Enabled, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return item, ErrNotFound
	} else if err != nil {
		return item, err
	}
	rows, err := q.QueryContext(ctx, `SELECT public_key FROM agent_keys WHERE agent_id=? AND enabled=1 ORDER BY public_key`, id)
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

// AgentRegistration reads one registered agent with its active public keys.
func (s *Store) AgentRegistration(ctx context.Context, id string) (AgentRegistration, error) {
	return agentRegistrationTx(ctx, s.db, id)
}

// AgentRegistrations pages registered agents (never issuer principals), newest
// first. Filters: agent, enabled (1/0).
func (s *Store) AgentRegistrations(ctx context.Context, q HistoryQuery) (AuthorizationPage, error) {
	where, args, err := q.where(map[string]string{"agent": "id", "enabled": "enabled"}, []string{"id"})
	if err != nil {
		return AuthorizationPage{}, err
	}
	args = append(args, q.Limit+1)
	rows, err := s.db.QueryContext(ctx, `SELECT id,created_at FROM agents WHERE instr(id,'.')=0 AND `+strings.Join(where, " AND ")+` ORDER BY created_at DESC,id DESC LIMIT ?`, args...)
	if err != nil {
		return AuthorizationPage{}, err
	}
	type row struct {
		id      string
		created int64
	}
	var found []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.created); err != nil {
			rows.Close()
			return AuthorizationPage{}, err
		}
		found = append(found, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return AuthorizationPage{}, err
	}
	page := AuthorizationPage{Items: []map[string]any{}}
	for i, r := range found {
		if i == q.Limit {
			page.NextCursor = nextCursor(found[i-1].created, found[i-1].id)
			break
		}
		item, err := s.AgentRegistration(ctx, r.id)
		if err != nil {
			return page, err
		}
		page.Items = append(page.Items, map[string]any{"id": item.ID, "enabled": item.Enabled, "public_keys": item.PublicKeys, "etag": item.ETag, "created_at": item.CreatedAt, "updated_at": item.UpdatedAt})
	}
	return page, nil
}

// checkAgentETag refuses a change when expected is set and the agent's
// current state differs. It runs inside the writing transaction.
func checkAgentETag(ctx context.Context, tx *sql.Tx, id, expected string) error {
	if expected == "" {
		return nil
	}
	current, err := agentRegistrationTx(ctx, tx, id)
	if err != nil {
		return err
	}
	if current.ETag != expected {
		return ErrAgentConflict
	}
	return nil
}

// AgentSaveResult reports what a save took away from the agent.
type AgentSaveResult struct {
	KeysAdded     bool
	RevokedGrants int
	Denied        DeniedRequests
}

// SaveAgentAs creates or replaces an agent registration on behalf of a human
// operator or a management agent. A create refuses an existing ID. A non-empty
// expectedETag must match the current state or the save is refused.
//
// When a management agent (actorType "agent") adds a key the agent did not
// already have, every live grant the agent holds is revoked and its pending
// access and release requests are denied, atomically with the key change.
// Otherwise holding nebartva.agents.manage would let a caller enroll its own
// key on a more privileged agent and inherit that agent's approved access.
// Removing keys only takes access away and leaves grants alone.
func (s *Store) SaveAgentAs(ctx context.Context, item config.AgentConfig, create bool, actorType, actor, expectedETag string, now time.Time) (AgentSaveResult, error) {
	var outcome AgentSaveResult
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return outcome, err
	}
	defer tx.Rollback()
	if create {
		var exists int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents WHERE id=?`, item.ID).Scan(&exists); err != nil {
			return outcome, err
		}
		if exists > 0 {
			return outcome, ErrAgentExists
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO agents(id,enabled,created_at,updated_at) VALUES(?,?,?,?)`, item.ID, item.Enabled, now.Unix(), now.Unix()); err != nil {
			return outcome, err
		}
	} else {
		current, err := agentRegistrationTx(ctx, tx, item.ID)
		if err != nil {
			return outcome, err
		}
		if expectedETag != "" && current.ETag != expectedETag {
			return outcome, ErrAgentConflict
		}
		for _, key := range item.PublicKeys {
			if !slices.Contains(current.PublicKeys, key) {
				outcome.KeysAdded = true
			}
		}
		if outcome.KeysAdded && actorType == "agent" {
			sel := ManagementSelector{AgentID: item.ID}
			reason := "agent signing key added by " + actor
			if outcome.RevokedGrants, err = revokeGrantsTx(ctx, tx, sel, actorType, actor, reason, now); err != nil {
				return outcome, err
			}
			if outcome.Denied, err = denyRequestsTx(ctx, tx, sel, "all", actor, reason, now); err != nil {
				return outcome, err
			}
		}
		result, err := tx.ExecContext(ctx, `UPDATE agents SET enabled=?,updated_at=? WHERE id=? AND instr(id,'.')=0`, item.Enabled, now.Unix(), item.ID)
		if err != nil {
			return outcome, err
		}
		if n, _ := result.RowsAffected(); n != 1 {
			return outcome, ErrNotFound
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE agent_keys SET enabled=0 WHERE agent_id=?`, item.ID); err != nil {
		return outcome, err
	}
	for _, key := range item.PublicKeys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO agent_keys(id,agent_id,public_key,enabled,created_at) VALUES(?,?,?,1,?) ON CONFLICT(agent_id,public_key) DO UPDATE SET enabled=1`, newID(), item.ID, key, now.Unix()); err != nil {
			return outcome, err
		}
	}
	if err := s.sealMaterialTx(ctx, tx, "agent", item.ID, item); err != nil {
		return outcome, err
	}
	// Public keys are not secret; recording them makes every rotation traceable.
	keys := slices.Clone(item.PublicKeys)
	slices.Sort(keys)
	metadata := map[string]any{"created": create, "enabled": item.Enabled, "public_keys": keys, "keys_added": outcome.KeysAdded, "revoked_grants": outcome.RevokedGrants, "denied_requests": len(outcome.Denied.Requests), "denied_releases": len(outcome.Denied.Releases)}
	if err := insertAuditTx(ctx, tx, now, "agent.registration_saved", actorType, actor, "agent", item.ID, metadata); err != nil {
		return outcome, err
	}
	if err := tx.Commit(); err != nil {
		return outcome, err
	}
	return outcome, s.refreshAgents(ctx)
}

// SetAgentEnabledAs switches a registered agent on or off for a management
// agent, refusing a stale expectedETag.
func (s *Store) SetAgentEnabledAs(ctx context.Context, id string, enabled bool, actorType, actor, expectedETag string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkAgentETag(ctx, tx, id, expectedETag); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE agents SET enabled=?,updated_at=? WHERE id=? AND instr(id,'.')=0`, enabled, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := insertAuditTx(ctx, tx, now, "agent.state_changed", actorType, actor, "agent", id, map[string]any{"enabled": enabled}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.refreshAgents(ctx)
}
