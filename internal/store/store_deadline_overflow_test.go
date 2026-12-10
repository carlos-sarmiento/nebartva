package store

import (
	"math"
	"testing"
	"time"
)

// TestCreateRequestMaxInt64LifetimeCallerDeadlineSaturates is the end-to-end
// extreme for the lifetime overflow fix: a configured lifetime of MaxInt64 would
// overflow an integer-second sum in the caller-deadline clamp. The clamp must
// saturate the configured bound to the store maximum (never wrap negative), so
// a valid, strictly-future caller deadline is preserved instead of being clamped
// into the past and rejected.
func TestCreateRequestMaxInt64LifetimeCallerDeadlineSaturates(t *testing.T) {
	ctx := t.Context()
	base := time.Unix(1_787_880_000, 0).UTC()
	s := newDeadlineFixture(t, base)
	deadline := base.Add(10 * time.Minute)
	request, _, err := s.CreateRequest(ctx, deadlineParams("maxint64-lifetime", &deadline, base, math.MaxInt64))
	if err != nil {
		t.Fatalf("MaxInt64 lifetime + caller deadline must be created: %v", err)
	}
	if request.ExpiresAt == nil || !request.ExpiresAt.Equal(deadline) {
		t.Fatalf("caller deadline not preserved with MaxInt64 lifetime: %v", request.ExpiresAt)
	}
}
