package store

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"testing"
	"time"
)

func TestApprovalFeedIsBoundedSelectOnlyAndDoesNotSettleExpiryOrIssueNonces(t *testing.T) {
	ctx := t.Context()
	db, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	pub, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "fixture-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}}, Services: []config.ServiceConfig{{ID: "fixture-service", DisplayName: "Fixture", Enabled: true, ServiceTokens: []config.Secret{"synthetic-service-token"}, CallbackOrigin: "https://fixture.example", ValidationCallbackToken: "synthetic-callback"}}}
	now := time.Date(2026, 10, 7, 19, 0, 0, 0, time.UTC)
	if err = db.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	seed := func(index int, stamp time.Time) domain.Request {
		t.Helper()
		standing := true
		option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
		payload := json.RawMessage(fmt.Sprintf("{\"fixture\":%d}", index))
		req, _, err := db.CreateRequest(ctx, CreateRequestParams{Principal: identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "excluded-session"}, Service: domain.Service{ID: "fixture-service"}, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "fixture"}, Input: domain.GrantRequestInput{Purpose: "Read only synthetic metadata", Type: "fixture.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "fixture.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Fixture approval"}}, DecisionNonce: "unchanged-decision-nonce", Now: stamp, LifetimeSeconds: 3600})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	live := seed(1, now)
	for i := 3; i < 205; i++ {
		seed(i, now)
	}
	expired := seed(2, now.Add(-2*time.Hour))
	var decisionBefore, operatorBefore, statusBefore string
	if err = db.db.QueryRowContext(ctx, "SELECT decision_nonce_hash,operator_nonce_hash,status FROM requests WHERE id=?", live.ID).Scan(&decisionBefore, &operatorBefore, &statusBefore); err != nil {
		t.Fatal(err)
	}
	// Any accidental settlement/nonce write would fail this real SQLite guard.
	if _, err = db.db.ExecContext(ctx, "PRAGMA query_only=ON"); err != nil {
		t.Fatal(err)
	}
	rows, err := db.PendingApprovalFeed(ctx, now, 201)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 201 {
		t.Fatalf("lookahead rows=%d", len(rows))
	}
	for i, item := range rows {
		if item.ID == expired.ID {
			t.Fatal("expired request visible")
		}
		if item.Title != "Fixture approval" || item.Kind != "grant" {
			t.Fatal("metadata mismatch")
		}
		if i > 0 && rows[i-1].ID > item.ID {
			t.Fatal("unstable tie ordering")
		}
	}
	var decisionAfter, operatorAfter, statusAfter, expiredStatus string
	if err = db.db.QueryRowContext(ctx, "SELECT decision_nonce_hash,operator_nonce_hash,status FROM requests WHERE id=?", live.ID).Scan(&decisionAfter, &operatorAfter, &statusAfter); err != nil {
		t.Fatal(err)
	}
	if err = db.db.QueryRowContext(ctx, "SELECT status FROM requests WHERE id=?", expired.ID).Scan(&expiredStatus); err != nil {
		t.Fatal(err)
	}
	if decisionBefore != decisionAfter || operatorBefore != operatorAfter || statusBefore != statusAfter || expiredStatus != "pending" {
		t.Fatal("read mutated nonce or lifecycle state")
	}
	if _, err = db.PendingApprovalFeed(ctx, now, 202); err == nil {
		t.Fatal("unbounded source read accepted")
	}
}
