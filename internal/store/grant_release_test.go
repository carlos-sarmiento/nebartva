package store

import (
	"errors"
	"testing"
	"time"
)

func TestFiniteReleaseRequiresHumanApproval(t *testing.T) {
	for _, viaService := range []bool{false, true} {
		name := "agent"
		if viaService {
			name = "service"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			now := time.Unix(1_787_880_000, 0).UTC()
			f := newGrantFixture(t, now)
			ttl := int64(300)
			grant := f.seed("canary", &ttl, now)
			release := func(at time.Time) (bool, string, error) {
				if viaService {
					return f.store.ReleaseServiceGrant(ctx, grant.ID, "canary", f.principal, at)
				}
				return f.store.ReleaseGrant(ctx, grant.ID, f.principal, at)
			}
			released, id, err := release(now)
			if err != nil || released || id == "" {
				t.Fatalf("release=%v id=%q err=%v", released, id, err)
			}
			if released, duplicate, err := release(now); err != nil || released || duplicate != id {
				t.Fatalf("duplicate=%q released=%v err=%v", duplicate, released, err)
			}
			assertActive := func() {
				t.Helper()
				status, err := f.store.ServiceGrantStatus(ctx, grant.ID, "canary", now)
				if err != nil || !status.Active || status.RevokedAt != nil || f.notificationCount() != 0 {
					t.Fatalf("premature revocation: %#v err=%v", status, err)
				}
			}
			assertActive()
			snapshot, err := f.store.OperatorSnapshot(ctx, now)
			if err != nil || len(snapshot.PendingReleases) != 1 || snapshot.PendingReleases[0]["id"] != id {
				t.Fatalf("snapshot=%#v err=%v", snapshot.PendingReleases, err)
			}
			feed, err := f.store.PendingApprovalFeed(ctx, now, 10)
			if err != nil || len(feed) != 1 || feed[0].ID != id || feed[0].ExpiresAt == nil {
				t.Fatalf("feed=%#v err=%v", feed, err)
			}
			if err := f.store.IssueReleaseOperatorNonce(ctx, id, "decision"); err != nil {
				t.Fatal(err)
			}
			if err := f.store.DecideGrantRelease(ctx, id, "wrong", "operator", true, now); !errors.Is(err, ErrDecisionReplay) {
				t.Fatalf("wrong nonce: %v", err)
			}
			assertActive()
			if err := f.store.DecideGrantRelease(ctx, id, "decision", "operator", false, now); err != nil {
				t.Fatal(err)
			}
			assertActive()
			_, secondID, err := release(now)
			if err != nil || secondID == "" || secondID == id {
				t.Fatalf("new request=%q err=%v", secondID, err)
			}
			if err := f.store.IssueReleaseOperatorNonce(ctx, secondID, "approve"); err != nil {
				t.Fatal(err)
			}
			if err := f.store.DecideGrantRelease(ctx, secondID, "approve", "operator", true, now); err != nil {
				t.Fatal(err)
			}
			status, err := f.store.ServiceGrantStatus(ctx, grant.ID, "canary", now)
			if err != nil || status.Active || status.RevokedAt == nil || f.notificationCount() != 1 {
				t.Fatalf("approved release=%#v err=%v", status, err)
			}
			if err := f.store.DecideGrantRelease(ctx, secondID, "approve", "operator", true, now); !errors.Is(err, ErrRequestSettled) {
				t.Fatalf("replay: %v", err)
			}
		})
	}
}

func TestPendingReleaseDoesNotPreventNaturalExpiry(t *testing.T) {
	ctx := t.Context()
	now := time.Unix(1_787_880_000, 0).UTC()
	f := newGrantFixture(t, now)
	ttl := int64(300)
	grant := f.seed("canary", &ttl, now)
	_, id, err := f.store.ReleaseGrant(ctx, grant.ID, f.principal, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.IssueReleaseOperatorNonce(ctx, id, "approve"); err != nil {
		t.Fatal(err)
	}
	expired := now.Add(300 * time.Second)
	status, err := f.store.ServiceGrantStatus(ctx, grant.ID, "canary", expired)
	if err != nil || status.Active || status.RevokedAt != nil {
		t.Fatalf("expiry=%#v err=%v", status, err)
	}
	snapshot, err := f.store.OperatorSnapshot(ctx, expired)
	if err != nil || len(snapshot.PendingReleases) != 0 {
		t.Fatalf("expired inbox=%#v err=%v", snapshot.PendingReleases, err)
	}
	feed, err := f.store.PendingApprovalFeed(ctx, expired, 10)
	if err != nil || len(feed) != 0 {
		t.Fatalf("expired feed=%#v err=%v", feed, err)
	}
	notifications, err := f.store.PendingReleaseNotifications(ctx, expired, 0, 10)
	if err != nil || len(notifications) != 0 {
		t.Fatalf("expired notifications=%#v err=%v", notifications, err)
	}
	if err := f.store.DecideGrantRelease(ctx, id, "approve", "operator", true, expired); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired approval: %v", err)
	}
	if _, _, err := f.store.ReleaseGrant(ctx, grant.ID, f.principal, expired); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired release: %v", err)
	}
	if f.notificationCount() != 0 {
		t.Fatal("expiry created revocation notification")
	}
}
