package store

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func TestHistoryPaginatesFullFilteredHistoryWithStableTies(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now().UTC().Truncate(time.Second)
	for i := 0; i < 180; i++ {
		agent := "other"
		if i%2 == 0 {
			agent = "target"
		}
		_, err := s.db.Exec(`INSERT INTO authorization_events(id,created_at,service_id,agent_id,scope,decision,reason,correlation_id) VALUES(?,?,?,?,?,'deny','no_matching_grant','')`, fmt.Sprintf("event-%03d", i), now.Unix(), "service", agent, "agent")
		if err != nil {
			t.Fatal(err)
		}
	}
	f := AuthorizationFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "agent", Values: []string{"target"}}, {Field: "service", Values: []string{"service"}}, {Field: "decision", Values: []string{"deny"}}, {Field: "scope", Values: []string{"agent"}}}, From: now, Until: now, Limit: 13}}
	seen := map[string]bool{}
	for {
		page, err := s.AuthorizationHistory(t.Context(), f)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range page.Items {
			id := item["id"].(string)
			if seen[id] {
				t.Fatalf("duplicate %s", id)
			}
			seen[id] = true
			if item["agent_id"] != "target" {
				t.Fatal("filter ignored")
			}
		}
		if page.NextCursor == "" {
			break
		}
		f.Cursor = page.NextCursor
	}
	if len(seen) != 90 {
		t.Fatalf("got %d events", len(seen))
	}
	f.Cursor = "not a cursor"
	if _, err := s.AuthorizationHistory(t.Context(), f); err == nil {
		t.Fatal("invalid cursor accepted")
	}
	// An anonymous failure has no agent, and "is none of" keeps it.
	if _, err := s.db.Exec(`INSERT INTO authorization_events(id,created_at,decision,reason,correlation_id) VALUES('anonymous',?,'deny','agent_unknown','')`, now.Unix()); err != nil {
		t.Fatal(err)
	}
	excluded, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "agent", Values: []string{"target", "other"}, Exclude: true}}, Limit: 10}})
	if err != nil || len(excluded.Items) != 1 || excluded.Items[0]["id"] != "anonymous" {
		t.Fatalf("exclusion=%v err=%v", excluded.Items, err)
	}
	if found, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{HistoryQuery{Text: []string{"agent_unk"}, Limit: 10}}); err != nil || len(found.Items) != 1 {
		t.Fatalf("text search=%v err=%v", found.Items, err)
	}
	f.Cursor = ""
	f.From = now.Add(time.Second)
	page, err := s.AuthorizationHistory(t.Context(), f)
	if err != nil || len(page.Items) != 0 {
		t.Fatal("date filter ignored")
	}
}
func TestDashboardRegistrationsSurviveRestartAndTokensStayPrivate(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("a", 32)))
	agent := config.AgentConfig{ID: "dashboard-agent", Enabled: true, PublicKeys: []string{key}}
	service := config.ServiceConfig{ID: "dashboard-service", DisplayName: "Dashboard service", Enabled: true, CallbackOrigin: "https://example.test", ServiceTokens: []config.Secret{config.Secret(strings.Repeat("t", 32))}, ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}
	if err := s.SaveAgent(ctx, agent, true, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveService(ctx, service, true, "operator", now); err != nil {
		t.Fatal(err)
	}
	var material string
	if err := s.db.QueryRow(`SELECT material FROM operator_registrations WHERE kind='service'`).Scan(&material); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(material, service.ValidationCallbackToken.Value()) || strings.Contains(material, service.ServiceTokens[0].Value()) {
		t.Fatal("plaintext credentials persisted")
	}
	if _, err := s.AuthenticateService(ctx, service.ServiceTokens[0].Value()); err != nil {
		t.Fatal(err)
	}
	oldToken := service.ServiceTokens[0]
	service.ServiceTokens = []config.Secret{config.Secret(strings.Repeat("u", 32))}
	service.DisplayName = "Updated service"
	if err := s.SaveService(ctx, service, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateService(ctx, oldToken.Value()); err == nil {
		t.Fatal("old token remains active")
	}
	other := service
	other.ID = "other"
	if err := s.SaveService(ctx, other, true, "operator", now); err == nil {
		t.Fatal("duplicate token accepted")
	}
	if _, err := s.Service(ctx, "other"); err == nil {
		t.Fatal("failed save was not rolled back")
	}
	if err := s.SetAgentEnabled(ctx, agent.ID, false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Conflicting startup material must not erase a dashboard save.
	cfg.Agents = []config.AgentConfig{{ID: agent.ID, Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("b", 32)))}}}
	cfg.Services = []config.ServiceConfig{{ID: service.ID, DisplayName: "Old configuration", CallbackOrigin: "https://old.test", ServiceTokens: []config.Secret{oldToken}, ValidationCallbackToken: "old-callback"}}
	if err := s.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	restored, err := s.ServiceMaterial(ctx, service.ID)
	if err != nil || restored.DisplayName != "Updated service" || restored.ValidationCallbackToken != service.ValidationCallbackToken {
		t.Fatalf("restore failed: %v", err)
	}
	if _, err := s.AuthenticateService(ctx, service.ServiceTokens[0].Value()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateService(ctx, oldToken.Value()); err == nil {
		t.Fatal("bootstrap restored obsolete token")
	}
	keys, err := s.AgentKeys(ctx, agent.ID)
	if err != nil || len(keys) != 1 || keys[0] != key {
		t.Fatal("keys were overwritten")
	}
	enabled, _, ok := s.LookupAgentKeys(agent.ID)
	if !ok || enabled {
		t.Fatal("disable did not persist")
	}
}

func TestAuthorizationSortPaginatesAcrossTiesAndNulls(t *testing.T) {
	s, err := Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i, agent := range []any{"zulu", "alpha", nil, "alpha", "bravo"} {
		_, err := s.db.Exec(`INSERT INTO authorization_events(id,created_at,agent_id,decision,reason,correlation_id) VALUES(?,?,?,'deny','no_matching_grant','')`, fmt.Sprintf("sort-%d", i), 1700000000+i, agent)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		direction string
		want      []string
	}{
		{"asc", []string{"sort-2", "sort-1", "sort-3", "sort-4", "sort-0"}},
		{"desc", []string{"sort-0", "sort-4", "sort-3", "sort-1", "sort-2"}},
	} {
		t.Run(c.direction, func(t *testing.T) {
			q := HistoryQuery{Sort: "agent_id", Direction: c.direction, Limit: 2}
			var ids []string
			for {
				page, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{q})
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range page.Items {
					ids = append(ids, row["id"].(string))
				}
				if page.NextCursor == "" {
					break
				}
				q.Cursor = page.NextCursor
				if len(ids) > 10 {
					t.Fatal("pagination did not end")
				}
			}
			if fmt.Sprint(ids) != fmt.Sprint(c.want) {
				t.Fatalf("ids=%v want=%v", ids, c.want)
			}
		})
	}
	first, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{HistoryQuery{Sort: "agent_id", Direction: "asc", Limit: 2}})
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []HistoryQuery{
		{Sort: "agent_id", Direction: "desc", Cursor: first.NextCursor, Limit: 2},
		{Sort: "reason", Direction: "asc", Cursor: first.NextCursor, Limit: 2},
		{Sort: "id; DROP TABLE agents", Limit: 2},
		{Sort: "created_at", Direction: "sideways", Limit: 2},
	} {
		if _, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{q}); err == nil {
			t.Fatalf("accepted invalid sort/cursor: %+v", q)
		}
	}
	for key := range authorizationSorts {
		if _, err := s.AuthorizationHistory(t.Context(), AuthorizationFilter{HistoryQuery{Sort: key, Limit: 2}}); err != nil {
			t.Fatalf("sort %s: %v", key, err)
		}
	}
}
