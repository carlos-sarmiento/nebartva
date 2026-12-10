package store

import (
	"context"
	"testing"
)

func TestActorNamesAreDisplayTextBesideTheStablePrincipal(t *testing.T) {
	principal := HumanPrincipal("00000000-0000-7000-8000-000000000001")
	ctx := WithActorName(context.Background(), principal, "Carlos Sarmiento")
	if got := ActorLabel(ctx, principal); got != "Carlos Sarmiento (human:00000000-0000-7000-8000-000000000001)" {
		t.Fatalf("named label: %q", got)
	}
	if got := ActorLabel(context.Background(), principal); got != "User 00000000 (human:00000000-0000-7000-8000-000000000001)" {
		t.Fatalf("fallback label: %q", got)
	}
	// Channel and legacy actors keep their recorded text.
	for _, actor := range []string{"00000000-0000-7000-8000-000000000001", "operator@example.test", "human:"} {
		if got := ActorLabel(ctx, actor); got != actor {
			t.Fatalf("%q relabelled as %q", actor, got)
		}
	}
	// The name attaches only to the acting human, never to other rows.
	if got := auditMetadata(ctx, "human", principal, map[string]any{"enabled": true}); got["actor_name"] != "Carlos Sarmiento" || got["enabled"] != true {
		t.Fatalf("human metadata: %v", got)
	}
	original := map[string]any{}
	for _, row := range []struct{ actorType, actorID string }{{"system", principal}, {"agent", principal}, {"human", "operator@example.test"}} {
		if got := auditMetadata(ctx, row.actorType, row.actorID, original); got["actor_name"] != nil {
			t.Fatalf("%s %s gained a name: %v", row.actorType, row.actorID, got)
		}
	}
	auditMetadata(ctx, "human", principal, original)
	if len(original) != 0 {
		t.Fatal("caller metadata was modified")
	}
	if WithActorName(context.Background(), principal, "") != context.Background() {
		t.Fatal("empty name attached")
	}
}
