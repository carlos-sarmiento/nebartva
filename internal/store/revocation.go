package store

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

// RevocationNotification is one outbox row announcing a grant revocation to
// the service that owns the grant.
type RevocationNotification struct {
	ID        string
	GrantID   string
	ServiceID string
	RevokedAt time.Time
	Reason    string
	State     string
	Attempts  int
}

// ServiceGrantStatus reports one grant to the service that owns it. Grants
// owned by any other service are indistinguishable from missing ones.
//
// An operator standing override of a time-limited request is reported with the
// same rolling lease that session authorization checks see: while it is active
// its expiry is always OverrideLease after now, and once revoked its expiry is
// the revocation instant. The field set never changes, and expires_at is null
// only for genuine standing access.
func (s *Store) ServiceGrantStatus(ctx context.Context, grantID, serviceID string, now time.Time) (domain.GrantStatus, error) {
	var expiresAt, revokedAt sql.NullInt64
	var overrideOf string
	err := s.db.QueryRowContext(ctx, `SELECT expires_at,revoked_at,override_of FROM grants WHERE id=? AND service_id=?`, grantID, serviceID).Scan(&expiresAt, &revokedAt, &overrideOf)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.GrantStatus{}, ErrNotFound
	}
	if err != nil {
		return domain.GrantStatus{}, err
	}
	if overrideOf == "finite" && !expiresAt.Valid {
		lease := LeaseExpiry(now).Unix()
		if revokedAt.Valid {
			lease = revokedAt.Int64
		}
		expiresAt = sql.NullInt64{Int64: lease, Valid: true}
	}
	status := domain.GrantStatus{GrantID: grantID, Active: !revokedAt.Valid && (!expiresAt.Valid || expiresAt.Int64 > now.Unix())}
	if expiresAt.Valid {
		status.ExpiresAt = &expiresAt.Int64
	}
	if revokedAt.Valid {
		status.RevokedAt = &revokedAt.Int64
	}
	return status, nil
}

// enqueueRevocationNotificationTx records the owning-service push inside the
// revoking transaction, so no committed revocation can lack its notification.
func enqueueRevocationNotificationTx(ctx context.Context, tx *sql.Tx, grantID string, now time.Time) error {
	result, err := tx.ExecContext(ctx, `INSERT INTO grant_revocation_notifications(id,grant_id,service_id,revoked_at,reason,state,created_at) SELECT ?,id,service_id,revoked_at,COALESCE(revoke_reason,''),'pending',? FROM grants WHERE id=? AND revoked_at IS NOT NULL`, newID(), now.Unix(), grantID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return errors.New("revocation_notification_not_recorded")
	}
	return nil
}

// DueRevocationNotifications lists undelivered notifications that were never
// attempted or whose last attempt is at least retryAfter old, oldest first.
// Services in exclude (already being pushed) are left out and each service
// contributes at most perService rows, so one service's backlog can never
// crowd other services out of a batch.
func (s *Store) DueRevocationNotifications(ctx context.Context, now time.Time, retryAfter time.Duration, limit, perService int, exclude []string) ([]RevocationNotification, error) {
	args := []any{now.Add(-retryAfter).Unix()}
	excluded := ""
	if len(exclude) > 0 {
		excluded = " AND service_id NOT IN (?" + strings.Repeat(",?", len(exclude)-1) + ")"
		for _, service := range exclude {
			args = append(args, service)
		}
	}
	args = append(args, perService, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT id,grant_id,service_id,revoked_at,reason,state,attempts FROM (
		SELECT id,grant_id,service_id,revoked_at,reason,state,attempts,created_at,
			ROW_NUMBER() OVER (PARTITION BY service_id ORDER BY created_at,id) AS service_rank
		FROM grant_revocation_notifications
		WHERE state IN ('pending','failed') AND (last_attempt_at IS NULL OR last_attempt_at<=?)`+excluded+`
	) WHERE service_rank<=? ORDER BY created_at,id LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var notifications []RevocationNotification
	for rows.Next() {
		var notification RevocationNotification
		var revokedAt int64
		if err := rows.Scan(&notification.ID, &notification.GrantID, &notification.ServiceID, &revokedAt, &notification.Reason, &notification.State, &notification.Attempts); err != nil {
			return nil, err
		}
		notification.RevokedAt = time.Unix(revokedAt, 0).UTC()
		notifications = append(notifications, notification)
	}
	return notifications, rows.Err()
}

// RevocationNotificationByGrant returns the outbox row for one grant.
func (s *Store) RevocationNotificationByGrant(ctx context.Context, grantID string) (RevocationNotification, error) {
	var notification RevocationNotification
	var revokedAt int64
	err := s.db.QueryRowContext(ctx, `SELECT id,grant_id,service_id,revoked_at,reason,state,attempts FROM grant_revocation_notifications WHERE grant_id=?`, grantID).Scan(&notification.ID, &notification.GrantID, &notification.ServiceID, &revokedAt, &notification.Reason, &notification.State, &notification.Attempts)
	if errors.Is(err, sql.ErrNoRows) {
		return notification, ErrNotFound
	}
	notification.RevokedAt = time.Unix(revokedAt, 0).UTC()
	return notification, err
}

// RecordRevocationDelivery settles one attempt. outcome is "delivered" or
// "failed"; a failure that reaches maxAttempts becomes "abandoned" and is
// audited. It returns the resulting state. Rows settled as "skipped" predate
// schema 11, when services without a revocation URL were never pushed.
func (s *Store) RecordRevocationDelivery(ctx context.Context, id, outcome, category string, maxAttempts int, now time.Time) (string, error) {
	if outcome != "delivered" && outcome != "failed" {
		return "", errors.New("revocation_outcome_invalid")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	// The first statement writes, so the transaction takes SQLite's write lock
	// under busy_timeout instead of failing a read-to-write upgrade when push
	// workers and other writers overlap.
	const increment = 1
	var grantID, serviceID, state string
	var attempts int
	err = tx.QueryRowContext(ctx, `UPDATE grant_revocation_notifications SET
			attempts=attempts+?1,
			state=CASE WHEN ?2='failed' AND attempts+?1>=?3 THEN 'abandoned' ELSE ?2 END,
			settled_at=CASE WHEN ?2='failed' AND attempts+?1<?3 THEN NULL ELSE ?4 END,
			last_attempt_at=?4, last_error=?5
		WHERE id=?6 AND state IN ('pending','failed')
		RETURNING grant_id,service_id,attempts,state`,
		increment, outcome, maxAttempts, now.Unix(), bounded(category, 128), id).Scan(&grantID, &serviceID, &attempts, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if state == "abandoned" {
		if err := insertAuditTx(ctx, tx, now, "grant.revocation_notification_abandoned", "system", "nebartva", "grant", grantID, map[string]any{"service_id": serviceID, "attempts": attempts, "last_error": bounded(category, 128)}); err != nil {
			return "", err
		}
	}
	return state, tx.Commit()
}
