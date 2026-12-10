package store

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

// Archiving a service revokes what its identity holds at other services, and
// those destinations are told through the outbox. Deleting the archived
// service must wait for that delivery: deleting would drop the outbox row and
// the destination would never learn its grant was revoked.
func TestDeletingAServiceWaitsForItsIdentitysRevocationsToBeDelivered(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	s := f.store
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	if _, _, _, err := s.EnrollServiceIdentity(ctx, "canary", "service.canary", []string{encoded}, now); err != nil {
		t.Fatal(err)
	}
	// service.canary holds a standing grant at "other".
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	payload := json.RawMessage(`{"resource":"x"}`)
	request, _, err := s.CreateRequest(ctx, CreateRequestParams{
		Principal: identity.Principal{AgentID: "service.canary", SessionFingerprint: "service"}, OwnerKind: OwnerService,
		Service: domain.Service{ID: "other"}, Origin: "agent", Channel: domain.Channel{Adapter: "operator", Target: "console"},
		Input:      domain.GrantRequestInput{Purpose: "x", ServiceID: "other", Type: "other.access", Payload: payload, Scope: domain.ScopeAgent, Standing: &option.Standing},
		RawPayload: payload, Requested: option, CanonicalPayload: payload,
		Validation:    domain.ValidationResponse{Valid: true, CanonicalType: "other.access", CanonicalPayload: payload, RequestedOption: option},
		DecisionNonce: "nonce", Now: now, LifetimeSeconds: 3600,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := s.Decide(ctx, request.ID, "nonce", "approver", option, true, now)
	if err != nil || grant == nil {
		t.Fatalf("grant=%#v err=%v", grant, err)
	}
	registration, err := s.ServiceRegistration(ctx, "canary")
	if err != nil {
		t.Fatal(err)
	}
	if _, revoked, err := s.ArchiveService(ctx, "canary", registration.Revision, "manager", now); err != nil || revoked != 1 {
		t.Fatalf("archive revoked=%d err=%v", revoked, err)
	}
	registration, _ = s.ServiceRegistration(ctx, "canary")
	notification, err := s.RevocationNotificationByGrant(ctx, grant.ID)
	if err != nil || notification.ServiceID != "other" {
		t.Fatalf("notification=%#v err=%v", notification, err)
	}
	if err := s.DeleteServiceAs(ctx, "canary", registration.Revision, "agent", "manager", now); !errors.Is(err, ErrServiceRevocationsUndelivered) {
		t.Fatalf("delete while pending: %v", err)
	}
	// A failed attempt is still retrying.
	if state, err := s.RecordRevocationDelivery(ctx, notification.ID, "failed", "unreachable", 5, now); err != nil || state != "failed" {
		t.Fatalf("state=%q err=%v", state, err)
	}
	if err := s.DeleteServiceAs(ctx, "canary", registration.Revision, "agent", "manager", now); !errors.Is(err, ErrServiceRevocationsUndelivered) {
		t.Fatalf("delete while retrying: %v", err)
	}
	if _, err := s.RecordRevocationDelivery(ctx, notification.ID, "delivered", "", 5, now); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteServiceAs(ctx, "canary", registration.Revision, "agent", "manager", now); err != nil {
		t.Fatalf("delete after delivery: %v", err)
	}
	if _, err := s.ServiceIdentity(ctx, "service.canary"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("identity survived: %v", err)
	}
}
