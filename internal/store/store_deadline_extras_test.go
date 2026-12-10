package store

import (
	"errors"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestCreateRequestAppliesCallerDeadlineWithUnlimitedLifetime(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)

	// Configured lifetime 0 means no configured pending window; a caller deadline
	// must still bound the request, while an omitted deadline stays unbounded.
	bounded := base.Add(30 * time.Minute)
	restricted, _, err := s.CreateRequest(ctx, deadlineParams("unlimited-limited", &bounded, base, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !restricted.ExpiresAt.Equal(bounded) {
		t.Fatalf("caller deadline not applied with unlimited lifetime: %v", restricted.ExpiresAt)
	}

	unlimited, _, err := s.CreateRequest(ctx, deadlineParams("unlimited-open", nil, base, 0))
	if err != nil {
		t.Fatal(err)
	}
	if unlimited.ExpiresAt != nil {
		t.Fatalf("omitted deadline should be unbounded with unlimited lifetime: %v", *unlimited.ExpiresAt)
	}
}

func TestOperatorDecisionBoundaryEqualityExpired(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)
	deadline := base.Add(10 * time.Minute)
	request, _, err := s.CreateRequest(ctx, deadlineParams("operator-boundary", &deadline, base, 3600))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.IssueOperatorNonce(ctx, request.ID, "operator-nonce"); err != nil {
		t.Fatal(err)
	}
	ttl := int64(900)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	// Approving exactly at the deadline instant must be expired on the operator path too.
	if _, grant, err := s.DecideOperator(ctx, request.ID, "operator-nonce", "operator", option, true, false, deadline); !errors.Is(err, ErrRequestExpired) || grant != nil {
		t.Fatalf("operator boundary must not grant: grant=%#v err=%v", grant, err)
	}
	if got := s.grantCountFor(t, request.ID); got != 0 {
		t.Fatalf("operator boundary created grants: %d", got)
	}
}
