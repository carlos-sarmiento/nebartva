package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

func newDeadlineFixture(t *testing.T, now time.Time) *Store {
	t.Helper()
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	public, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"canary-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "canary-callback"}},
	}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	return persistent
}

func deadlineParams(purpose string, deadline *time.Time, now time.Time, lifetime int64) CreateRequestParams {
	ttl := int64(900)
	payload := json.RawMessage(`{"resource":"status"}`)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Canary", Summary: "Read"}}
	return CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"},
		Service:   domain.Service{ID: "canary"}, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: purpose, ServiceID: "canary", Type: "canary.read", Payload: payload, Scope: domain.ScopeSession, TTLSeconds: &ttl},
		RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: validation, DecisionNonce: "nonce", Now: now, ExpiresAt: deadline, LifetimeSeconds: lifetime,
	}
}

func (s *Store) grantCountFor(t *testing.T, requestID string) int {
	t.Helper()
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM grants WHERE request_id=?`, requestID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestCreateRequestPersistsCallerDeadlineAndOmittedDefault(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	bounded := base.Add(10 * time.Minute)
	requested, duplicate, err := s.CreateRequest(ctx, deadlineParams("bounded", &bounded, base, 3600))
	if err != nil || duplicate {
		t.Fatalf("bounded create duplicate=%v err=%v", duplicate, err)
	}
	if requested.ExpiresAt == nil || !requested.ExpiresAt.Equal(bounded) {
		t.Fatalf("caller deadline not persisted: %v", requested.ExpiresAt)
	}

	omitted, _, err := s.CreateRequest(ctx, deadlineParams("omitted", nil, base, 3600))
	if err != nil {
		t.Fatal(err)
	}
	if omitted.ExpiresAt == nil || !omitted.ExpiresAt.Equal(base.Add(time.Hour)) {
		t.Fatalf("omitted default not the configured lifetime: %v", omitted.ExpiresAt)
	}
}

func TestLateApprovalAfterCallerDeadlineCreatesNoGrant(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)
	deadline := base.Add(10 * time.Minute)
	request, _, err := s.CreateRequest(ctx, deadlineParams("late", &deadline, base, 3600))
	if err != nil {
		t.Fatal(err)
	}
	ttl := int64(900)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}

	// Timely approval, just inside the deadline, still grants.
	if _, grant, err := s.Decide(ctx, request.ID, "nonce", "approver", option, true, base.Add(9*time.Minute)); err != nil || grant == nil {
		t.Fatalf("timely approval should grant: grant=%#v err=%v", grant, err)
	}

	// A second, independent request lapses; a late approval 25 minutes later must
	// not create a grant and must settle it as expired.
	second, _, err := s.CreateRequest(ctx, deadlineParams("late-again", &deadline, base, 3600))
	if err != nil {
		t.Fatal(err)
	}
	if _, grant, err := s.Decide(ctx, second.ID, "nonce", "approver", option, true, base.Add(25*time.Minute)); !errors.Is(err, ErrRequestExpired) || grant != nil {
		t.Fatalf("late approval must not grant: grant=%#v err=%v", grant, err)
	}
	if got := s.grantCountFor(t, second.ID); got != 0 {
		t.Fatalf("late approval created grants: %d", got)
	}
	settled, err := s.Request(ctx, second.ID)
	if err != nil || settled.Status != "expired" {
		t.Fatalf("late request state=%#v err=%v", settled.Status, err)
	}

	// Boundary equality: approving exactly at the deadline instant is expired.
	third, _, err := s.CreateRequest(ctx, deadlineParams("boundary", &deadline, base, 3600))
	if err != nil {
		t.Fatal(err)
	}
	if _, grant, err := s.Decide(ctx, third.ID, "nonce", "approver", option, true, deadline); !errors.Is(err, ErrRequestExpired) || grant != nil {
		t.Fatalf("boundary approval must not grant: grant=%#v err=%v", grant, err)
	}
}

func TestDuplicateTightensButNeverExtendsPendingDeadline(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	// A caller deadline beyond the configured lifetime is clamped to the
	// configured bound, so start from exactly that bound.
	firstDeadline := base.Add(time.Hour)
	first, duplicate, err := s.CreateRequest(ctx, deadlineParams("shared", &firstDeadline, base, 3600))
	if err != nil || duplicate {
		t.Fatalf("first create duplicate=%v err=%v", duplicate, err)
	}
	if !first.ExpiresAt.Equal(firstDeadline) {
		t.Fatalf("first deadline=%v", first.ExpiresAt)
	}

	// A retry carrying a tighter deadline tightens the pending request.
	tight := base.Add(10 * time.Minute)
	reused, duplicate, err := s.CreateRequest(ctx, deadlineParams("shared", &tight, base, 3600))
	if err != nil || !duplicate || reused.ID != first.ID {
		t.Fatalf("tighter retry duplicate=%v id=%s err=%v", duplicate, reused.ID, err)
	}
	if !reused.ExpiresAt.Equal(tight) {
		t.Fatalf("tighter retry did not tighten: %v", reused.ExpiresAt)
	}

	// A retry carrying a longer deadline must not extend the now-tighter bound.
	longer := base.Add(3 * time.Hour)
	reused, duplicate, err = s.CreateRequest(ctx, deadlineParams("shared", &longer, base, 3600))
	if err != nil || !duplicate || reused.ID != first.ID {
		t.Fatalf("longer retry duplicate=%v id=%s err=%v", duplicate, reused.ID, err)
	}
	if !reused.ExpiresAt.Equal(tight) {
		t.Fatalf("longer retry extended the deadline: %v", reused.ExpiresAt)
	}

	// An omitted deadline on retry must also not extend the bound.
	reused, duplicate, err = s.CreateRequest(ctx, deadlineParams("shared", nil, base, 3600))
	if err != nil || !duplicate || reused.ID != first.ID {
		t.Fatalf("omitted retry duplicate=%v id=%s err=%v", duplicate, reused.ID, err)
	}
	if !reused.ExpiresAt.Equal(tight) {
		t.Fatalf("omitted retry extended the deadline: %v", reused.ExpiresAt)
	}
}

func TestSubSecondDeadlineFloorRejectsNotStrictlyFuture(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	// A deadline strictly in the future at full precision but flooring to a
	// whole second that is not strictly after now must be rejected, never
	// persisted as an already-past instant.
	now := base.Add(900 * time.Millisecond)
	deadline := base
	_, _, err := s.CreateRequest(ctx, deadlineParams("subsecond-reject", &deadline, now, 3600))
	if err == nil {
		t.Fatalf("subsecond-floored deadline persisted instead of rejected")
	}
	if !strings.Contains(err.Error(), "request_deadline_invalid") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestDeadlineFloorRejectsEquality(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	// A deadline equal to the current whole-second floor must be rejected: the
	// pending window must remain strictly in the future after flooring.
	now := base.Add(900 * time.Millisecond)
	deadline := base
	_, _, err := s.CreateRequest(ctx, deadlineParams("equality-reject", &deadline, now, 3600))
	if err == nil || !strings.Contains(err.Error(), "request_deadline_invalid") {
		t.Fatalf("equality deadline not rejected: %v", err)
	}
}

func TestZeroLifetimeUnboundedDuplicateTightens(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	// A stored pending request with no configured pending window (expires_at=0)
	// must be tightened by a later finite deadline; 0 is a longer bound, not a
	// shorter one, so the update must apply.
	first, _, err := s.CreateRequest(ctx, deadlineParams("zerolife", nil, base, 0))
	if err != nil {
		t.Fatal(err)
	}
	if first.ExpiresAt != nil {
		t.Fatalf("unbounded request has deadline: %v", *first.ExpiresAt)
	}
	reused, duplicate, err := s.CreateRequest(ctx, deadlineParams("zerolife", nil, base, 0))
	if err != nil || !duplicate || reused.ID != first.ID {
		t.Fatalf("duplicate=%v id=%s err=%v", duplicate, reused.ID, err)
	}
	finite := base.Add(10 * time.Minute)
	reused, duplicate, err = s.CreateRequest(ctx, deadlineParams("zerolife", &finite, base, 0))
	if err != nil || !duplicate || reused.ID != first.ID {
		t.Fatalf("finite retry duplicate=%v id=%s err=%v", duplicate, reused.ID, err)
	}
	if reused.ExpiresAt == nil || !reused.ExpiresAt.Equal(finite) {
		t.Fatalf("unbounded duplicate not tightened to %v: %v", finite, reused.ExpiresAt)
	}
}
