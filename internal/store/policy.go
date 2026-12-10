package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

// The operator policy (request signers, principal issuers, Ikat approvers,
// audit exclusions, the agent-scope switch and request limits) is one JSON
// document. Startup imports it once from YAML; from then on the database owns
// it and operator saves replace it under an optimistic revision.
var ErrPolicyConflict = errors.New("policy_revision_conflict")

const policySchema = `CREATE TABLE IF NOT EXISTS operator_policy (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  document TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK (revision >= 1),
  updated_at INTEGER NOT NULL
);`

// excludedEventSet holds the services whose authorization events are not
// recorded. It is swapped whole when the policy changes.
type excludedEventSet = atomic.Pointer[map[string]bool]

func (s *Store) setExcludedEvents(ids []string) {
	set := make(map[string]bool, len(ids))
	for _, id := range ids {
		set[id] = true
	}
	s.excludedEvents.Store(&set)
}

// SetExcludedEventServices replaces the audit exclusion set at runtime.
func (s *Store) SetExcludedEventServices(ids []string) { s.setExcludedEvents(ids) }

func policyTx(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}) (config.Policy, int64, bool, error) {
	var document string
	var revision int64
	err := q.QueryRowContext(ctx, `SELECT document,revision FROM operator_policy WHERE id=1`).Scan(&document, &revision)
	if errors.Is(err, sql.ErrNoRows) {
		return config.Policy{}, 0, false, nil
	}
	if err != nil {
		return config.Policy{}, 0, false, err
	}
	var policy config.Policy
	if err := json.Unmarshal([]byte(document), &policy); err != nil {
		return config.Policy{}, 0, false, errors.New("stored operator policy is unreadable")
	}
	return policy, revision, true, nil
}

// Policy returns the stored policy and its revision; found is false before
// the first import.
func (s *Store) Policy(ctx context.Context) (config.Policy, int64, bool, error) {
	return policyTx(ctx, s.db)
}

// SavePolicy replaces the policy when expectedRevision is current and
// records which sections changed. The caller has validated the document.
func (s *Store) SavePolicy(ctx context.Context, policy config.Policy, expectedRevision int64, sections []string, actor string, now time.Time) (int64, error) {
	document, err := json.Marshal(policy)
	if err != nil {
		return 0, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE operator_policy SET document=?,revision=revision+1,updated_at=? WHERE id=1 AND revision=?`, string(document), now.Unix(), expectedRevision)
	if err != nil {
		return 0, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return 0, ErrPolicyConflict
	}
	if err := insertAuditTx(ctx, tx, now, "policy.changed", "human", actor, "policy", "operator", map[string]any{"sections": sections, "revision": expectedRevision + 1}); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.setExcludedEvents(policy.AuditExcludedEventServices)
	return expectedRevision + 1, nil
}

// PolicyRegistry lists the durable agent and service registrations that
// policy references are checked against, as startup checks them.
func (s *Store) PolicyRegistry(ctx context.Context) ([]config.AgentConfig, []config.ServiceConfig, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT kind,id FROM operator_registrations ORDER BY kind,id`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var agents []config.AgentConfig
	var services []config.ServiceConfig
	for rows.Next() {
		var kind, id string
		if err := rows.Scan(&kind, &id); err != nil {
			return nil, nil, err
		}
		if kind == "agent" {
			agents = append(agents, config.AgentConfig{ID: id})
		} else if kind == "service" {
			services = append(services, config.ServiceConfig{ID: id})
		}
	}
	return agents, services, rows.Err()
}
