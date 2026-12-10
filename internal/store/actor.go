package store

import (
	"context"
	"strings"
)

// HumanPrincipalPrefix starts every operator principal Nebartva records for a
// human verified by the auth gateway: "human:<subject>". The subject is the
// gateway's opaque, stable X-Auth-Subject for the one configured issuer.
// Decisions recorded before the gateway migration carry the operator's email
// address instead; both are opaque text to every reader of the audit trail.
const HumanPrincipalPrefix = "human:"

// HumanPrincipal returns the stable principal for a verified human subject.
func HumanPrincipal(subject string) string { return HumanPrincipalPrefix + subject }

// HumanFallbackName is the short subject-derived label shown when a human
// principal has no usable display name. It returns "" for other actors.
func HumanFallbackName(principal string) string {
	subject, ok := strings.CutPrefix(principal, HumanPrincipalPrefix)
	if !ok || subject == "" {
		return ""
	}
	if len(subject) > 8 {
		subject = subject[:8]
	}
	return "User " + subject
}

type actorNameKey struct{}

type actorName struct {
	actor string
	name  string
}

// WithActorName attaches the display name of the human acting as actor. It is
// display text only: audit rows key on actor, and the name is recorded beside
// it as actor_name. An empty name attaches nothing.
func WithActorName(ctx context.Context, actor, name string) context.Context {
	if actor == "" || name == "" {
		return ctx
	}
	return context.WithValue(ctx, actorNameKey{}, actorName{actor: actor, name: name})
}

// ActorName returns the display name attached for actor, or "".
func ActorName(ctx context.Context, actor string) string {
	value, ok := ctx.Value(actorNameKey{}).(actorName)
	if !ok || actor == "" || value.actor != actor {
		return ""
	}
	return value.name
}

// ActorLabel is the decision attribution shown to approvers in a channel:
// the display name beside the stable principal when one is attached, the
// subject-derived label for an unnamed human, and the actor itself otherwise.
func ActorLabel(ctx context.Context, actor string) string {
	if name := ActorName(ctx, actor); name != "" {
		return name + " (" + actor + ")"
	}
	if fallback := HumanFallbackName(actor); fallback != "" {
		return fallback + " (" + actor + ")"
	}
	return actor
}

// auditMetadata adds the attached display name of a human actor to an audit
// row's metadata without changing the caller's map.
func auditMetadata(ctx context.Context, actorType, actorID string, metadata map[string]any) map[string]any {
	name := ""
	if actorType == "human" {
		name = ActorName(ctx, actorID)
	}
	if name == "" {
		return metadata
	}
	merged := make(map[string]any, len(metadata)+1)
	for key, value := range metadata {
		merged[key] = value
	}
	merged["actor_name"] = name
	return merged
}
