package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestRequestHistoryReportsEveryOutcome(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ctx := t.Context()
	ttl := int64(600)
	option := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}
	create := func(resource string, at time.Time, lifetime int64) domain.Request {
		t.Helper()
		payload := json.RawMessage(fmt.Sprintf(`{"resource":%q}`, resource))
		validation := domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Read " + resource}}
		request, _, err := f.store.CreateRequest(ctx, CreateRequestParams{
			Principal: f.principal, Service: domain.Service{ID: "canary"}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
			Input:      domain.GrantRequestInput{Purpose: "check " + resource, ServiceID: "canary", Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: &ttl},
			RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: validation, DecisionNonce: "nonce-" + resource, Now: at, LifetimeSeconds: lifetime,
		})
		if err != nil {
			t.Fatal(err)
		}
		return request
	}
	approved := create("approved", now, 3600)
	_, grant, err := f.store.Decide(ctx, approved.ID, "nonce-approved", "human-1", option, true, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	revoked := create("revoked", now.Add(time.Minute), 3600)
	_, revokedGrant, err := f.store.Decide(ctx, revoked.ID, "nonce-revoked", "human-1", option, true, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RevokeGrant(ctx, revokedGrant.ID, "human", "human-1", "test", now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	denied := create("denied", now.Add(3*time.Minute), 3600)
	if _, _, err := f.store.Decide(ctx, denied.ID, "nonce-denied", "human-2", option, false, now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	// Lapsed but not yet swept: still 'pending' in SQLite.
	lapsed := create("lapsed", now.Add(4*time.Minute), 60)
	pending := create("pending", now.Add(5*time.Minute), 3600)

	at := now.Add(10 * time.Minute)
	page, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Limit: 50}, at})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		id, status, grantState string
	}{{pending.ID, "pending", ""}, {lapsed.ID, "expired", ""}, {denied.ID, "denied", ""}, {revoked.ID, "approved", "revoked"}, {approved.ID, "approved", "active"}}
	if len(page.Items) != len(want) || page.NextCursor != "" {
		t.Fatalf("items=%d cursor=%q", len(page.Items), page.NextCursor)
	}
	for i, w := range want {
		row := page.Items[i]
		if row["id"] != w.id || row["status"] != w.status || row["grant_state"] != w.grantState {
			t.Fatalf("row %d = %v %v %v, want %+v", i, row["id"], row["status"], row["grant_state"], w)
		}
	}
	if row := page.Items[4]; row["grant_id"] != grant.ID || row["decided_by"] != "human-1" || row["purpose"] != "check approved" || row["selected_option"].(domain.Option).Scope != domain.ScopeAgent {
		t.Fatalf("approved row=%#v", row)
	}
	if _, found := page.Items[2]["selected_option"]; found {
		t.Fatal("denied request reported a selected option")
	}
	if display := page.Items[0]["display"].(domain.Display); display.Title != "Read pending" {
		t.Fatalf("display=%#v", display)
	}

	// The lapsed request filters as expired, not pending, before any sweep.
	expired, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "status", Values: []string{"expired"}}}, Limit: 50}, at})
	if err != nil || len(expired.Items) != 1 || expired.Items[0]["id"] != lapsed.ID {
		t.Fatalf("expired filter=%#v err=%v", expired.Items, err)
	}
	if still, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "status", Values: []string{"pending"}}}, Limit: 50}, at}); err != nil || len(still.Items) != 1 || still.Items[0]["id"] != pending.ID {
		t.Fatalf("pending filter=%#v err=%v", still.Items, err)
	}
	if other, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "service", Values: []string{"other"}}}, Limit: 50}, at}); err != nil || len(other.Items) != 0 {
		t.Fatalf("service filter=%#v err=%v", other.Items, err)
	}

	ids := func(q HistoryQuery) string {
		t.Helper()
		q.Limit = 50
		page, err := f.store.RequestHistory(ctx, RequestFilter{q, at})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, row := range page.Items {
			out = append(out, row["purpose"].(string))
		}
		return fmt.Sprint(out)
	}
	for _, c := range []struct {
		query HistoryQuery
		want  string
	}{
		{HistoryQuery{Clauses: []HistoryClause{{Field: "status", Values: []string{"denied", "expired"}}}}, "[check lapsed check denied]"},
		{HistoryQuery{Clauses: []HistoryClause{{Field: "status", Values: []string{"approved", "pending"}, Exclude: true}}}, "[check lapsed check denied]"},
		// Two clauses on one field AND together.
		{HistoryQuery{Clauses: []HistoryClause{{Field: "status", Values: []string{"approved", "denied"}}, {Field: "status", Values: []string{"denied"}, Exclude: true}}}, "[check revoked check approved]"},
		{HistoryQuery{Text: []string{"Read appro"}}, "[check approved]"},
		{HistoryQuery{Text: []string{"check", "pend"}}, "[check pending]"},
		// LIKE wildcards in text are matched literally.
		{HistoryQuery{Text: []string{"%"}}, "[]"},
		{HistoryQuery{Clauses: []HistoryClause{{Field: "agent", Values: []string{"agent-a"}, Exclude: true}}}, "[]"},
	} {
		if got := ids(c.query); got != c.want {
			t.Errorf("%+v = %s, want %s", c.query, got, c.want)
		}
	}
	if _, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "purpose", Values: []string{"x"}}}, Limit: 5}, at}); err == nil {
		t.Fatal("unknown field accepted")
	}

	first, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Limit: 2}, at})
	if err != nil || len(first.Items) != 2 || first.NextCursor == "" {
		t.Fatalf("first page=%d cursor=%q err=%v", len(first.Items), first.NextCursor, err)
	}
	second, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Cursor: first.NextCursor, Limit: 2}, at})
	if err != nil || len(second.Items) != 2 || second.Items[0]["id"] != denied.ID {
		t.Fatalf("second page=%#v err=%v", second.Items, err)
	}
	if _, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Cursor: "bad", Limit: 2}, at}); err == nil || err.Error() != "invalid_cursor" {
		t.Fatalf("bad cursor err=%v", err)
	}
}

func TestRequestHistoryIncludesGrantReleases(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ctx := t.Context()
	release := func(grant domain.Grant, at time.Time) string {
		t.Helper()
		_, id, err := f.store.ReleaseGrant(ctx, grant.ID, f.principal, at)
		if err != nil || id == "" {
			t.Fatalf("release id=%q err=%v", id, err)
		}
		return id
	}
	decide := func(id string, approve bool, at time.Time) {
		t.Helper()
		if err := f.store.IssueReleaseOperatorNonce(ctx, id, "nonce-"+id); err != nil {
			t.Fatal(err)
		}
		if err := f.store.DecideGrantRelease(ctx, id, "nonce-"+id, "human-1", approve, at); err != nil {
			t.Fatal(err)
		}
	}
	released := release(f.seed("canary", nil, now), now.Add(time.Minute))
	decide(released, true, now.Add(2*time.Minute))
	kept := release(f.seed("canary", nil, now), now.Add(3*time.Minute))
	decide(kept, false, now.Add(4*time.Minute))
	pending := release(f.seed("canary", nil, now), now.Add(5*time.Minute))
	// A release whose grant is revoked before anyone decides is moot.
	moot := f.seed("canary", nil, now)
	cancelled := release(moot, now.Add(6*time.Minute))
	if err := f.store.RevokeGrant(ctx, moot.ID, "human", "human-1", "test", now.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}

	at := now.Add(10 * time.Minute)
	page, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "kind", Values: []string{"release"}}}, Limit: 50}, at})
	if err != nil {
		t.Fatal(err)
	}
	want := []struct{ id, status, grant, decidedBy string }{
		{cancelled, "cancelled", "revoked", ""},
		{pending, "pending", "active", ""},
		{kept, "denied", "active", "human-1"},
		{released, "approved", "revoked", "human-1"},
	}
	if len(page.Items) != len(want) {
		t.Fatalf("items=%v", page.Items)
	}
	for i, w := range want {
		row := page.Items[i]
		if row["id"] != w.id || row["kind"] != "release" || row["status"] != w.status || row["grant_state"] != w.grant || row["decided_by"] != w.decidedBy || row["origin"] != "agent" {
			t.Errorf("row %d = %v, want %+v", i, row, w)
		}
		if row["display"].(domain.Display).Title != "Resource" {
			t.Errorf("row %d display = %v", i, row["display"])
		}
	}
	// Releases and the grant requests they release interleave by time.
	all, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Limit: 50}, at})
	if err != nil || len(all.Items) != 8 || all.Items[0]["id"] != cancelled {
		t.Fatalf("all=%d first=%v err=%v", len(all.Items), all.Items, err)
	}
	if access, err := f.store.RequestHistory(ctx, RequestFilter{HistoryQuery{Clauses: []HistoryClause{{Field: "kind", Values: []string{"release"}, Exclude: true}}, Limit: 50}, at}); err != nil || len(access.Items) != 4 || access.Items[0]["kind"] != "access" {
		t.Fatalf("access=%v err=%v", access.Items, err)
	}
}

func TestRequestHistorySortsBeforePagination(t *testing.T) {
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ttl := int64(600)
	option := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}
	for i, title := range []string{"Zulu", "Alpha", "Bravo", "Alpha"} {
		payload := json.RawMessage(fmt.Sprintf(`{"resource":%q}`, title+fmt.Sprint(i)))
		_, _, err := f.store.CreateRequest(t.Context(), CreateRequestParams{Principal: f.principal, Service: domain.Service{ID: "canary"}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"}, Input: domain.GrantRequestInput{Purpose: title, ServiceID: "canary", Type: "resource.read", Payload: payload, Scope: domain.ScopeAgent, TTLSeconds: &ttl}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "resource.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: title}}, DecisionNonce: fmt.Sprint(i), Now: now.Add(time.Duration(i) * time.Second), LifetimeSeconds: 3600})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, direction := range []string{"asc", "desc"} {
		q := HistoryQuery{Sort: "capability", Direction: direction, Limit: 1}
		var titles []string
		seen := map[string]bool{}
		for {
			page, err := f.store.RequestHistory(t.Context(), RequestFilter{q, now})
			if err != nil {
				t.Fatal(err)
			}
			for _, row := range page.Items {
				id := row["id"].(string)
				if seen[id] {
					t.Fatal("duplicate row")
				}
				seen[id] = true
				titles = append(titles, row["display"].(domain.Display).Title)
			}
			if page.NextCursor == "" {
				break
			}
			q.Cursor = page.NextCursor
			if len(titles) > 5 {
				t.Fatal("pagination did not end")
			}
		}
		want := []string{"Alpha", "Alpha", "Bravo", "Zulu"}
		if direction == "desc" {
			want = []string{"Zulu", "Bravo", "Alpha", "Alpha"}
		}
		if fmt.Sprint(titles) != fmt.Sprint(want) {
			t.Fatalf("%s: %v", direction, titles)
		}
	}
	for key := range requestSorts {
		if _, err := f.store.RequestHistory(t.Context(), RequestFilter{HistoryQuery{Sort: key, Limit: 2}, now}); err != nil {
			t.Fatalf("sort %s: %v", key, err)
		}
	}
}
