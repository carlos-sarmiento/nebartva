package authority

import (
	"context"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var approvalChannelID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

type ApprovalOriginChannel struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	URL  string `json:"url"`
}
type ApprovalReadItem struct {
	OriginChannel *ApprovalOriginChannel `json:"origin_channel,omitempty"`
	ID            string                 `json:"id"`
	Kind          string                 `json:"kind"`
	AgentID       string                 `json:"agent_id"`
	ServiceID     string                 `json:"service_id"`
	Title         string                 `json:"title"`
	Purpose       string                 `json:"purpose"`
	Capability    string                 `json:"capability"`
	CreatedAt     string                 `json:"created_at"`
	ExpiresAt     string                 `json:"expires_at,omitempty"`
	URL           string                 `json:"url"`
}
type ApprovalReadScope struct {
	Kind     string `json:"kind"`
	ReaderID string `json:"reader_id"`
}
type ApprovalReadSnapshot struct {
	SchemaVersion int                `json:"schema_version"`
	Scope         ApprovalReadScope  `json:"scope"`
	CheckedAt     string             `json:"checked_at"`
	Truncated     bool               `json:"truncated"`
	Items         []ApprovalReadItem `json:"items"`
}

// ApprovalRead is a SELECT-only view of the existing global operator approval
// scope. Caller identity is supplied only after dedicated-reader authentication.
func (a *Authority) ApprovalRead(ctx context.Context, readerID string) (ApprovalReadSnapshot, error) {
	now := a.now().UTC()
	out := ApprovalReadSnapshot{SchemaVersion: 1, Scope: ApprovalReadScope{Kind: "operator-pending", ReaderID: readerID}, CheckedAt: now.Format(time.RFC3339Nano), Items: make([]ApprovalReadItem, 0)}
	base, err := url.Parse(a.cfg().Server.PublicOrigin)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil {
		return out, errors.New("approval origin invalid")
	}
	operatorURL := base.ResolveReference(&url.URL{Path: "/operator/"}).String()
	rows, err := a.store.PendingApprovalFeed(ctx, now, 201)
	if err != nil {
		return out, err
	}
	if len(rows) > 200 {
		out.Truncated = true
		rows = rows[:200]
	}
	for _, row := range rows {
		title := strings.TrimSpace(row.Title)
		if title == "" {
			title = "Approval requested"
		}
		item := ApprovalReadItem{ID: row.ID, Kind: row.Kind, AgentID: row.AgentID, ServiceID: row.ServiceID, Title: title, Purpose: row.Purpose, Capability: row.Capability, CreatedAt: row.CreatedAt.Format(time.RFC3339Nano), URL: operatorURL}
		if row.ExpiresAt != nil {
			item.ExpiresAt = row.ExpiresAt.Format(time.RFC3339Nano)
		}
		if row.ChannelAdapter == "ikat" && approvalChannelID.MatchString(row.ChannelTarget) && a.cfg().Channels.Ikat != nil {
			channelBase, parseErr := url.Parse(a.cfg().Channels.Ikat.BaseURL)
			if parseErr == nil && channelBase.Scheme == "https" && channelBase.Host != "" && channelBase.User == nil {
				channelURL := channelBase.ResolveReference(&url.URL{Path: "/channels/" + row.ChannelTarget}).String()
				item.OriginChannel = &ApprovalOriginChannel{Kind: "ikat", ID: row.ChannelTarget, URL: channelURL}
			}
		}
		out.Items = append(out.Items, item)
	}
	return out, nil
}
