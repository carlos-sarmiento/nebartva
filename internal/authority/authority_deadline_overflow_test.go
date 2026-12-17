package authority

import (
	"math"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

// TestRequestGrantSupportedLifetimeShortCallerDeadline guards against lifetime
// overflow in the caller-deadline clamp. 31556952000 seconds is a supported, already-tested
// lifetime for config/store, but time.Duration(lifetime) * time.Second overflows
// int64 nanoseconds. The old now.Add(time.Duration(lifetime) * time.Second)
// wrapped into a past bound, so a finite caller deadline was clamped into the
// past and rejected. With the overflow-safe integer-second clamp the short
// caller deadline is preserved.
func TestRequestGrantSupportedLifetimeShortCallerDeadline(t *testing.T) {
	const supportedLifetime = int64(31_556_952_000)
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, supportedLifetime, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(),
		identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"},
		domain.Channel{Adapter: "ikat", Target: "channel"},
		deadlineInput(base.Add(10*time.Minute).UTC().Format(time.RFC3339)),
		"agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("supported lifetime + short caller deadline: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(10 * time.Minute)) {
		t.Fatalf("caller deadline persisted = %v, want %v", got, base.Add(10*time.Minute))
	}
}

// TestRequestGrantMaxInt64LifetimeShortCallerDeadline is the end-to-end extreme
// for lifetime overflow: with a MaxInt64 configured lifetime, both the
// authority and the store saturate their integer-second configured bounds, so
// the short, strictly-future caller deadline is accepted and preserved rather
// than clamped into the past by an overflowed configured bound.
func TestRequestGrantMaxInt64LifetimeShortCallerDeadline(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	grantAuthority, persistent := newDeadlineAuthority(t, math.MaxInt64, base, nil)
	result, err := grantAuthority.RequestGrant(t.Context(),
		identity.Principal{AgentID: "agent-a", SessionFingerprint: "session"},
		domain.Channel{Adapter: "ikat", Target: "channel"},
		deadlineInput(base.Add(10*time.Minute).UTC().Format(time.RFC3339)),
		"agent", nil)
	if err != nil || result.State != "pending" {
		t.Fatalf("MaxInt64 lifetime + short caller deadline: state=%s err=%v", result.State, err)
	}
	if got := requestExpiresAt(t, persistent, result); !got.Equal(base.Add(10 * time.Minute)) {
		t.Fatalf("caller deadline persisted = %v, want %v", got, base.Add(10*time.Minute))
	}
}

// TestRequestDeadlineOverflowSafeIntegerSecondClamp exercises requestDeadline
// directly for the supported lifetime and the MaxInt64 configuration extreme. A
// short, strictly-future caller deadline must be preserved in both cases rather
// than clamped into the past by an overflowed configured bound.
func TestRequestDeadlineOverflowSafeIntegerSecondClamp(t *testing.T) {
	base := time.Unix(1_787_880_000, 0).UTC()
	expect := base.Add(10 * time.Minute)
	caller := expect.UTC().Format(time.RFC3339)

	const supportedLifetime = int64(31_556_952_000)
	supported, _ := newDeadlineAuthority(t, supportedLifetime, base, nil)
	got, err := supported.requestDeadline(caller, base)
	if err != nil {
		t.Fatalf("supported lifetime must resolve the caller deadline: %v", err)
	}
	if !got.Equal(expect) {
		t.Fatalf("supported lifetime must preserve the caller deadline, got %v", got)
	}

	absurd, _ := newDeadlineAuthority(t, math.MaxInt64, base, nil)
	gotAbsurd, err := absurd.requestDeadline(caller, base)
	if err != nil {
		t.Fatalf("MaxInt64 lifetime must resolve the caller deadline: %v", err)
	}
	if !gotAbsurd.Equal(expect) {
		t.Fatalf("MaxInt64 lifetime must not drag the caller deadline into the past, got %v", gotAbsurd)
	}
}
