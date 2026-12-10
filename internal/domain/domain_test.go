package domain

import (
	"math"
	"testing"
)

func TestFiniteTTLHasSafeUpperBound(t *testing.T) {
	maximum := MaxFiniteTTLSeconds
	if err := (Option{Scope: ScopeAgent, TTLSeconds: &maximum}).Validate(); err != nil {
		t.Fatalf("maximum finite TTL rejected: %v", err)
	}
	tooLarge := maximum + 1
	if err := (Option{Scope: ScopeAgent, TTLSeconds: &tooLarge}).Validate(); err == nil {
		t.Fatal("finite TTL above maximum was accepted")
	}
	overflow := int64(math.MaxInt64)
	if err := (Option{Scope: ScopeAgent, TTLSeconds: &overflow}).Validate(); err == nil {
		t.Fatal("overflowing finite TTL was accepted")
	}
}
