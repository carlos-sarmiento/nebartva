package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// PendingApprovalMetadata owns only the bounded leaves authorized for readers.
// No payload, nonce, session identity, options or live Store objects escape.
type PendingApprovalMetadata struct {
	ID, Kind, AgentID, ServiceID, Title, Purpose, Capability string
	ChannelAdapter, ChannelTarget                            string
	CreatedAt                                                time.Time
	ExpiresAt                                                *time.Time
}

// PendingApprovalFeed uses one SELECT snapshot; no expiry settlement, nonce
// issuance, audit writes, or OperatorSnapshot call. A pending release is only
// actionable while its target is an active, unexpired grant.
func (s *Store) PendingApprovalFeed(ctx context.Context, now time.Time, limit int) ([]PendingApprovalMetadata, error) {
	if limit < 1 || limit > 201 {
		return nil, fmt.Errorf("invalid approval read bound")
	}
	rows, err := s.db.QueryContext(ctx, `
 SELECT id, kind, agent_id, service_id, title, purpose, capability, created_at, expires_at, channel_adapter, channel_target FROM (
 SELECT r.id, 'grant' AS kind, r.agent_id, r.service_id,
 substr(COALESCE(json_extract(r.validation_snapshot, '$.display.title'), ''),1,500) AS title,
 substr(r.purpose,1,1000) AS purpose, r.canonical_type AS capability, r.created_at, NULLIF(r.expires_at,0) AS expires_at, r.channel_adapter, r.channel_target
 FROM requests r WHERE r.status='pending' AND (r.expires_at=0 OR r.expires_at > ?)
 UNION ALL
 SELECT rr.id, 'release' AS kind, g.agent_id, g.service_id,
 'Release access' AS title, 'An access release needs approval' AS purpose,
 g.canonical_type AS capability, rr.created_at, g.expires_at, COALESCE(r.channel_adapter,''), COALESCE(r.channel_target,'')
 FROM grant_release_requests rr JOIN grants g ON g.id=rr.grant_id LEFT JOIN requests r ON r.id=g.request_id
 WHERE rr.status='pending' AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > ?)
 ) ORDER BY created_at ASC, id ASC, kind ASC LIMIT ?
 `, now.Unix(), now.Unix(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make([]PendingApprovalMetadata, 0)
	for rows.Next() {
		var item PendingApprovalMetadata
		var created int64
		var expires sql.NullInt64
		if err := rows.Scan(&item.ID, &item.Kind, &item.AgentID, &item.ServiceID, &item.Title, &item.Purpose, &item.Capability, &created, &expires, &item.ChannelAdapter, &item.ChannelTarget); err != nil {
			return nil, err
		}
		item.CreatedAt = time.Unix(created, 0).UTC()
		if expires.Valid {
			stamp := time.Unix(expires.Int64, 0).UTC()
			item.ExpiresAt = &stamp
		}
		result = append(result, item)
	}
	return result, rows.Err()
}
