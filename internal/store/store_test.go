package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
)

func TestRejectsNewerSQLiteSchema(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "nebartva.db")
	db, err := sql.Open("sqlite", "file:"+databasePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`PRAGMA user_version=17`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	if persistent, err := Open(t.Context(), directory); err == nil {
		persistent.Close()
		t.Fatal("newer SQLite schema was accepted")
	}
}

func TestAttestedAuthorizationExactRetryConflictRevocationAndConcurrency(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	publicKey, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(publicKey)}}}, Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "callback-token"}}}
	now := time.Unix(1_788_100_000, 0).UTC()
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.Service(ctx, "canary")
	if err != nil {
		t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "keyed-session"}
	standing := true
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: option, Display: domain.Display{Title: "Canary", Summary: "Read"}}
	request, _, err := persistent.CreateRequest(ctx, CreateRequestParams{Principal: principal, Service: service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "synthetic"}, Input: domain.GrantRequestInput{Purpose: "test", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: []byte(`{"resource":"status"}`), Requested: option, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation, DecisionNonce: "nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := persistent.Decide(ctx, request.ID, "nonce", "approver", option, true, now)
	if err != nil || grant == nil {
		t.Fatalf("grant=%#v error=%v", grant, err)
	}

	first, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-one", "fingerprint-one", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now)
	if err != nil || !first.Authorization.Allowed || first.Retry {
		t.Fatalf("first=%#v error=%v", first, err)
	}
	// A session ask is always covered by the agent's grant when no session
	// grant matches; there is no separate opt-in for the agent fallback.
	sessionAsk, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-session-ask", "fingerprint-session-ask", domain.ScopeSession, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now)
	if err != nil || !sessionAsk.Authorization.Allowed || sessionAsk.Authorization.GrantID != grant.ID || sessionAsk.Authorization.Scope != domain.ScopeAgent || sessionAsk.Authorization.ExpiresAt != nil {
		t.Fatalf("session ask=%#v error=%v", sessionAsk, err)
	}
	wrongPayload, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-wrong-payload", "fingerprint-wrong-payload", domain.ScopeSession, MatchOptions{}, "canary.read", []byte(`{"resource":"other"}`), "operation", now.Add(time.Minute), now)
	if err != nil || wrongPayload.Authorization.Allowed {
		t.Fatalf("wrong payload=%#v error=%v", wrongPayload, err)
	}
	retry, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-one", "fingerprint-one", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now)
	if err != nil || !retry.Authorization.Allowed || !retry.Retry {
		t.Fatalf("retry=%#v error=%v", retry, err)
	}
	conflict, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-one", "changed-fingerprint", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now)
	if err != nil || conflict.Authorization.Allowed || !conflict.Conflict || conflict.Authorization.Reason != "replay_conflict" {
		t.Fatalf("conflict=%#v error=%v", conflict, err)
	}
	if err := persistent.RevokeGrant(ctx, grant.ID, "human", "approver", "test", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	postRevocationRetry, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-one", "fingerprint-one", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now.Add(2*time.Second))
	if err != nil || !postRevocationRetry.Authorization.Allowed || !postRevocationRetry.Retry {
		t.Fatalf("recorded retry=%#v error=%v", postRevocationRetry, err)
	}
	newRequest, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "jti-two", "fingerprint-two", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now.Add(2*time.Second))
	if err != nil || newRequest.Authorization.Allowed || newRequest.Authorization.Reason != "no_matching_grant" {
		t.Fatalf("new request=%#v error=%v", newRequest, err)
	}

	var wait sync.WaitGroup
	errorsSeen := make(chan error, 12)
	for range 12 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := persistent.AuthorizeAttested(context.Background(), service, principal, "local", "jti-concurrent", "same-fingerprint", domain.ScopeAgent, MatchOptions{}, "canary.read", []byte(`{"resource":"status"}`), "operation", now.Add(time.Minute), now.Add(3*time.Second))
			if err != nil {
				errorsSeen <- err
				return
			}
			if result.Conflict {
				errorsSeen <- errors.New("unexpected conflict")
			}
		}()
	}
	wait.Wait()
	close(errorsSeen)
	for err := range errorsSeen {
		t.Fatal(err)
	}
	var count int
	if err := persistent.db.QueryRow(`SELECT COUNT(*) FROM request_attestation_replays WHERE signer_id='local' AND jti='jti-concurrent'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("count=%d error=%v", count, err)
	}
}

func TestReadFieldBundleAllowsOnlyApprovedFields(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	publicKey, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(publicKey)}}}, Services: []config.ServiceConfig{{ID: "passvault", DisplayName: "Secrets Broker", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://passwords.test", ValidationCallbackToken: "callback-token"}}}
	now := time.Unix(1_788_100_000, 0).UTC()
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.Service(ctx, "passvault")
	if err != nil {
		t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "one-session"}
	payload := []byte(`{"fields":["username","password"],"item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`)
	standing := false
	ttl := int64(300)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "password.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Read", Summary: "Two fields"}}
	request, _, err := persistent.CreateRequest(ctx, CreateRequestParams{Principal: principal, Service: service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "synthetic"}, Input: domain.GrantRequestInput{Purpose: "test", Type: "password.read", Payload: payload, Scope: domain.ScopeSession, Standing: &standing, TTLSeconds: &ttl}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: validation, DecisionNonce: "nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	_, grant, err := persistent.Decide(ctx, request.ID, "nonce", "approver", option, true, now)
	if err != nil || grant == nil {
		t.Fatalf("grant=%#v error=%v", grant, err)
	}
	for index, test := range []struct {
		payload string
		allowed bool
	}{
		{`{"field":"username","item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`, true},
		{`{"field":"password","item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`, true},
		{`{"field":"totp_code","item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`, false},
		{`{"field":"username","item_id":"other","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`, false},
		{`{"field":"username","item_id":"one","vault":{"email":"other@example.test","origin":"https://vault.test"}}`, false},
	} {
		result, err := persistent.AuthorizeAttested(ctx, service, principal, "local", fmt.Sprintf("subset-%d", index), fmt.Sprintf("fingerprint-%d", index), domain.ScopeSession, MatchOptions{FieldSubset: true}, "password.read", []byte(test.payload), "operation", now.Add(time.Minute), now)
		if err != nil || result.Authorization.Allowed != test.allowed {
			t.Fatalf("payload=%s result=%#v error=%v", test.payload, result, err)
		}
	}
	result, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "subset-disabled", "fingerprint-disabled", domain.ScopeSession, MatchOptions{}, "password.read", []byte(`{"field":"username","item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`), "operation", now.Add(time.Minute), now)
	if err != nil || result.Authorization.Allowed {
		t.Fatalf("subset without opt-in=%#v error=%v", result, err)
	}
	if err := persistent.RevokeGrant(ctx, grant.ID, "human", "approver", "test", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	revoked, err := persistent.AuthorizeAttested(ctx, service, principal, "local", "subset-revoked", "fingerprint-revoked", domain.ScopeSession, MatchOptions{FieldSubset: true}, "password.read", []byte(`{"field":"username","item_id":"one","vault":{"email":"owner@example.test","origin":"https://vault.test"}}`), "operation", now.Add(time.Minute), now.Add(2*time.Second))
	if err != nil || revoked.Authorization.Allowed {
		t.Fatalf("revoked bundle=%#v error=%v", revoked, err)
	}
}

func TestBootstrapIgnoresLegacyServiceTokenReassignment(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	now := time.Unix(1_787_880_000, 0).UTC()
	sharedToken := config.Secret("shared-service-token")
	secondToken := config.Secret("second-service-token")
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Services: []config.ServiceConfig{
		{ID: "alpha", DisplayName: "Alpha", Enabled: true, ServiceTokens: []config.Secret{sharedToken}, CallbackOrigin: "https://alpha.example.test", ValidationCallbackToken: "alpha-callback-token"},
		{ID: "beta", DisplayName: "Beta", Enabled: true, ServiceTokens: []config.Secret{secondToken}, CallbackOrigin: "https://beta.example.test", ValidationCallbackToken: "beta-callback-token"},
	}}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	cfg.Services[0].ServiceTokens = []config.Secret{"alpha-replacement-token"}
	cfg.Services[1].ServiceTokens = []config.Secret{sharedToken}
	if err := persistent.Bootstrap(ctx, cfg, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.AuthenticateService(ctx, sharedToken.Value())
	if err != nil || service.ID != "alpha" {
		t.Fatalf("original token owner changed: service=%#v err=%v", service, err)
	}
	service, err = persistent.AuthenticateService(ctx, secondToken.Value())
	if err != nil || service.ID != "beta" {
		t.Fatalf("legacy YAML mutated active tokens: service=%#v err=%v", service, err)
	}
}

func TestOperatorSnapshotHandlesAnonymousAuthorizationFailures(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	now := time.Unix(1_787_880_000, 0).UTC()
	if err := persistent.RecordAuthorizationFailure(ctx, "", "", "", "agent_token_invalid", "", now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.RecordAuthorizationFailure(ctx, "canary", "", "", "agent_token_invalid", "", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	snapshot, err := persistent.OperatorSnapshot(ctx, now.Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.RecentAuthorizations) != 2 {
		t.Fatalf("authorization events=%#v", snapshot.RecentAuthorizations)
	}
	latest := snapshot.RecentAuthorizations[0]
	if latest["decision"] != "deny" || latest["agent_id"] != "" || latest["scope"] != "" || latest["grant_id"] != "" {
		t.Fatalf("nullable authorization event=%#v", latest)
	}
}

func TestRequestGrantAuthorizeAndRevoke(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Nebartva Canary", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://canary.example.test", ValidationCallbackToken: "callback-token"}},
	}
	if err := store.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := store.AuthenticateService(ctx, "service-token")
	if err != nil {
		t.Fatal(err)
	}
	ttl := int64(3600)
	requested := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{
		Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: requested,
		ApprovalOptions: []domain.Option{{Label: "Standing", Scope: domain.ScopeAgent, Standing: true}},
		AdditionalData:  json.RawMessage(`{"resource_owner":"Operations"}`),
		Display:         domain.Display{Title: "Canary read", Summary: "Read fixed green status"},
	}
	params := CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint-a"}, Service: service, Origin: "agent",
		Channel:    domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "E2E", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeAgent, TTLSeconds: &ttl},
		RawPayload: []byte(`{"resource":"status"}`), Requested: requested, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation,
		DecisionNonce: "decision-nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second),
	}
	request, duplicate, err := store.CreateRequest(ctx, params)
	if err != nil || duplicate {
		t.Fatalf("create request: duplicate=%v err=%v", duplicate, err)
	}
	duplicateRequest, duplicate, err := store.CreateRequest(ctx, params)
	if err != nil || !duplicate || duplicateRequest.ID != request.ID {
		t.Fatalf("deduplicate request: id=%s duplicate=%v err=%v", duplicateRequest.ID, duplicate, err)
	}
	snapshot, err := store.OperatorSnapshot(ctx, now)
	if err != nil || len(snapshot.PendingRequests) != 1 || string(snapshot.PendingRequests[0]["additional_data"].(json.RawMessage)) != `{"resource_owner":"Operations"}` {
		t.Fatalf("operator snapshot omitted additional data: snapshot=%#v err=%v", snapshot.PendingRequests, err)
	}
	standing := validation.ApprovalOptions[0]
	_, grant, err := store.Decide(ctx, request.ID, "decision-nonce", "human-1", standing, true, now.Add(time.Minute))
	if err != nil || grant == nil || grant.ExpiresAt != nil {
		t.Fatalf("approve: grant=%#v err=%v", grant, err)
	}
	grantJSON, _ := json.Marshal(grant)
	if strings.Contains(string(grantJSON), "resource_owner") || strings.Contains(string(grantJSON), "additional_data") {
		t.Fatalf("request-only additional data leaked into grant: %s", grantJSON)
	}
	result, err := store.Authorize(ctx, service, identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint-b"}, domain.ScopeAgent, "canary.read", []byte(`{"resource":"status"}`), "corr", now.Add(2*time.Minute))
	if err != nil || !result.Allowed || result.GrantID != grant.ID {
		t.Fatalf("authorize: %#v err=%v", result, err)
	}
	if err := store.RevokeGrant(ctx, grant.ID, "human", "human-1", "test", now.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	result, err = store.Authorize(ctx, service, identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint-a"}, domain.ScopeAgent, "canary.read", []byte(`{"resource":"status"}`), "corr", now.Add(4*time.Minute))
	if err != nil || result.Allowed || result.Reason != "no_matching_grant" {
		t.Fatalf("authorize after revoke: %#v err=%v", result, err)
	}
}

func TestDecisionNonceAndSessionScopeFailClosed(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}}, Services: []config.ServiceConfig{{ID: "ssh", DisplayName: "Shell Access", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://ssh.example.test", ValidationCallbackToken: "callback-token"}}}
	if err := store.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, _ := store.AuthenticateService(ctx, "service-token")
	ttl := int64(60)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "ssh.connect", CanonicalPayload: json.RawMessage(`{"host":"dev"}`), RequestedOption: option, Display: domain.Display{Title: "SSH", Summary: "dev"}}
	params := CreateRequestParams{Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "a"}, Service: service, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"}, Input: domain.GrantRequestInput{Purpose: "test", ServiceID: "ssh", Type: "ssh.connect", Payload: json.RawMessage(`{"host":"dev"}`), Scope: domain.ScopeSession, TTLSeconds: &ttl}, RawPayload: []byte(`{"host":"dev"}`), Requested: option, CanonicalPayload: []byte(`{"host":"dev"}`), Validation: validation, DecisionNonce: "nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second)}
	request, _, err := store.CreateRequest(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.Decide(ctx, request.ID, "wrong", "human", option, true, now); !errors.Is(err, ErrDecisionReplay) {
		t.Fatalf("wrong nonce error=%v", err)
	}
	_, grant, err := store.Decide(ctx, request.ID, "nonce", "human", option, true, now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := store.Authorize(ctx, service, identity.Principal{AgentID: "agent-a", SessionFingerprint: "b"}, domain.ScopeSession, "ssh.connect", []byte(`{"host":"dev"}`), "", now)
	if err != nil || result.Allowed {
		t.Fatalf("cross-session result=%#v err=%v", result, err)
	}
	if _, _, err := store.ReleaseGrant(ctx, grant.ID, identity.Principal{AgentID: "agent-a", SessionFingerprint: "b"}, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross-session release error=%v", err)
	}
}

func TestOperatorStandingOverrideAndReleaseApproval(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://canary.example.test", ValidationCallbackToken: "callback-token"}},
	}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, _ := persistent.AuthenticateService(ctx, "service-token")
	ttl := int64(300)
	finite := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	standing := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: finite, Display: domain.Display{Title: "Canary", Summary: "Read status"}}
	params := CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "session-a"}, Service: service, Origin: "agent",
		Channel: domain.Channel{Adapter: "ikat", Target: "channel"}, Input: domain.GrantRequestInput{Purpose: "test", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeSession, TTLSeconds: &ttl},
		RawPayload: []byte(`{"resource":"status"}`), Requested: finite, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation, DecisionNonce: "agent-nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second),
	}
	request, _, err := persistent.CreateRequest(ctx, params)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := persistent.Decide(ctx, request.ID, "agent-nonce", "human", standing, true, now); err == nil {
		t.Fatal("agent-channel decision accepted an unoffered standing option")
	}
	if err := persistent.IssueOperatorNonce(ctx, request.ID, "operator-nonce"); err != nil {
		t.Fatal(err)
	}
	_, grant, err := persistent.DecideOperator(ctx, request.ID, "operator-nonce", "operator", standing, true, true, now)
	if err != nil || grant == nil || grant.ExpiresAt != nil || grant.Scope != domain.ScopeAgent {
		t.Fatalf("standing override grant=%#v err=%v", grant, err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "different-session"}
	released, releaseRequestID, err := persistent.ReleaseGrant(ctx, grant.ID, principal, now.Add(time.Minute))
	if err != nil || released || releaseRequestID == "" {
		t.Fatalf("release result: released=%v request=%q err=%v", released, releaseRequestID, err)
	}
	snapshot, err := persistent.OperatorSnapshot(ctx, now.Add(time.Minute))
	if err != nil || len(snapshot.PendingReleases) != 1 || snapshot.PendingReleases[0]["id"] != releaseRequestID {
		t.Fatalf("pending release missing from operator snapshot: %#v err=%v", snapshot.PendingReleases, err)
	}
	released, duplicateID, err := persistent.ReleaseGrant(ctx, grant.ID, principal, now.Add(2*time.Minute))
	if err != nil || released || duplicateID != releaseRequestID {
		t.Fatalf("duplicate release: released=%v request=%q err=%v", released, duplicateID, err)
	}
	result, err := persistent.Authorize(ctx, service, principal, domain.ScopeAgent, "canary.read", []byte(`{"resource":"status"}`), "", now.Add(3*time.Minute))
	if err != nil || !result.Allowed {
		t.Fatalf("pending release revoked grant: result=%#v err=%v", result, err)
	}
	if err := persistent.IssueReleaseOperatorNonce(ctx, releaseRequestID, "release-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := persistent.DecideGrantRelease(ctx, releaseRequestID, "wrong-nonce", "operator", true, now.Add(4*time.Minute)); !errors.Is(err, ErrDecisionReplay) {
		t.Fatalf("wrong release nonce error=%v", err)
	}
	if err := persistent.DecideGrantRelease(ctx, releaseRequestID, "release-nonce", "operator", false, now.Add(4*time.Minute)); err != nil {
		t.Fatal(err)
	}
	_, secondReleaseID, err := persistent.ReleaseGrant(ctx, grant.ID, principal, now.Add(5*time.Minute))
	if err != nil || secondReleaseID == "" || secondReleaseID == releaseRequestID {
		t.Fatalf("release after denial: request=%q err=%v", secondReleaseID, err)
	}
	if err := persistent.IssueReleaseOperatorNonce(ctx, secondReleaseID, "second-release-nonce"); err != nil {
		t.Fatal(err)
	}
	if err := persistent.DecideGrantRelease(ctx, secondReleaseID, "second-release-nonce", "operator", true, now.Add(6*time.Minute)); err != nil {
		t.Fatal(err)
	}
	result, err = persistent.Authorize(ctx, service, principal, domain.ScopeAgent, "canary.read", []byte(`{"resource":"status"}`), "", now.Add(7*time.Minute))
	if err != nil || result.Allowed {
		t.Fatalf("approved release kept grant active: result=%#v err=%v", result, err)
	}
}

func TestRawCredentialsAndSessionIDsNeverEnterSQLite(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	persistent, err := Open(ctx, directory)
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	serviceToken := "NEBARTVA_SERVICE_SECRET_CANARY_7A9F1D4C"
	callbackToken := "NEBARTVA_CALLBACK_SECRET_CANARY_83B2E6D0"
	rawSessionID := "NEBARTVA_RAW_SESSION_MUST_NOT_PERSIST_91C4"
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: "https://canary.example.test", ValidationCallbackToken: config.Secret(callbackToken)}},
	}
	now := time.Unix(1_787_880_000, 0).UTC()
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.AuthenticateService(ctx, serviceToken)
	if err != nil {
		t.Fatal(err)
	}
	_, err = persistent.Authorize(ctx, service, identity.Principal{AgentID: "agent-a", SessionFingerprint: identity.Fingerprint([]byte("0123456789abcdef0123456789abcdef"), rawSessionID)}, domain.ScopeSession, "canary.read", []byte(`{"resource":"status"}`), "correlation", now)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = persistent.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`)
	entries, err := os.ReadDir(directory)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(directory + string(os.PathSeparator) + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{serviceToken, callbackToken, rawSessionID} {
			if bytes.Contains(data, []byte(forbidden)) {
				t.Fatalf("forbidden plaintext found in SQLite file %s", entry.Name())
			}
		}
	}
}

func TestOperatorDisablePersistsAcrossConfigRefresh(t *testing.T) {
	ctx := context.Background()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}}, Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"first-service-token"}, CallbackOrigin: "https://canary.example.test", ValidationCallbackToken: "callback-token"}}}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.SetAgentEnabled(ctx, "agent-a", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	if err := persistent.SetServiceEnabled(ctx, "canary", false, "operator", now); err != nil {
		t.Fatal(err)
	}
	cfg.Services[0].ServiceTokens = []config.Secret{"second-service-token"}
	if err := persistent.Bootstrap(ctx, cfg, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if agent, _ := persistent.LookupAgent("agent-a"); agent.Enabled {
		t.Fatal("config refresh undid operator agent disable")
	}
	if _, err := persistent.AuthenticateService(ctx, "first-service-token"); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("durable token did not retain disabled service: %v", err)
	}
	if _, err := persistent.AuthenticateService(ctx, "second-service-token"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("legacy YAML rotated a durable credential: %v", err)
	}
	service, err := persistent.Service(ctx, "canary")
	if err == nil || service.Enabled {
		t.Fatal("config refresh undid operator service disable")
	}
}

func TestNotificationRetryCallbackHealthAndExpiryAudit(t *testing.T) {
	ctx := t.Context()
	persistent, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Agents:   []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{"service-token"}, CallbackOrigin: "https://canary.example.test", ValidationCallbackToken: "callback-token"}},
	}
	if err := persistent.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	service, err := persistent.AuthenticateService(ctx, "service-token")
	if err != nil {
		t.Fatal(err)
	}
	ttl := int64(60)
	option := domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: option, Display: domain.Display{Title: "Canary read", Summary: "Read status"}}
	request, _, err := persistent.CreateRequest(ctx, CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint"}, Service: service, Origin: "agent",
		Channel:    domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "retry", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeSession, TTLSeconds: &ttl},
		RawPayload: []byte(`{"resource":"status"}`), Requested: option, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation,
		DecisionNonce: "nonce", Now: now, LifetimeSeconds: 5,
	})
	if err != nil {
		t.Fatal(err)
	}
	if request.ExpiresAt == nil || request.ExpiresAt.Unix()-now.Unix() != 5 {
		t.Fatalf("finite request expiry=%v", request.ExpiresAt)
	}
	if err := persistent.MarkNotification(ctx, request.ID, "failed", "", now); err != nil {
		t.Fatal(err)
	}
	if pending, err := persistent.PendingNotifications(ctx, now.Add(2*time.Second), 3*time.Second, 10); err != nil || len(pending) != 0 {
		t.Fatalf("premature retries=%d err=%v", len(pending), err)
	}
	if pending, err := persistent.PendingNotifications(ctx, now.Add(4*time.Second), 3*time.Second, 10); err != nil || len(pending) != 1 || pending[0].ID != request.ID {
		t.Fatalf("eligible retries=%#v err=%v", pending, err)
	}
	if err := persistent.RecordCallbackResult(ctx, "canary", "agent-a", "validation_unavailable", false, now); err != nil {
		t.Fatal(err)
	}
	snapshot, err := persistent.OperatorSnapshot(ctx, now)
	if err != nil || len(snapshot.Services) != 1 || snapshot.Services[0]["callback_healthy"] != false || snapshot.Services[0]["callback_error"] != "validation_unavailable" {
		t.Fatalf("unhealthy callback snapshot=%#v err=%v", snapshot.Services, err)
	}
	if err := persistent.RecordCallbackResult(ctx, "canary", "agent-a", "", true, now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	snapshot, err = persistent.OperatorSnapshot(ctx, now.Add(time.Second))
	if err != nil || snapshot.Services[0]["callback_healthy"] != true {
		t.Fatalf("healthy callback snapshot=%#v err=%v", snapshot.Services, err)
	}
	millenniumSeconds := int64(31_556_952_000)
	millennium, _, err := persistent.CreateRequest(ctx, CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint"}, Service: service, Origin: "agent",
		Channel:    domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "millennium", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeSession, TTLSeconds: &ttl},
		RawPayload: []byte(`{"resource":"status"}`), Requested: option, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation,
		DecisionNonce: "millennium-nonce", Now: now, LifetimeSeconds: millenniumSeconds,
	})
	if err != nil || millennium.ExpiresAt == nil || millennium.ExpiresAt.Unix()-now.Unix() != millenniumSeconds {
		t.Fatalf("millennium request expiry=%v err=%v", millennium.ExpiresAt, err)
	}
	if _, _, err := persistent.Decide(ctx, millennium.ID, "millennium-nonce", "human", option, false, now); err != nil {
		t.Fatal(err)
	}
	never, _, err := persistent.CreateRequest(ctx, CreateRequestParams{
		Principal: identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint"}, Service: service, Origin: "agent",
		Channel:    domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "never", ServiceID: "canary", Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeSession, TTLSeconds: &ttl},
		RawPayload: []byte(`{"resource":"status"}`), Requested: option, CanonicalPayload: []byte(`{"resource":"status"}`), Validation: validation,
		DecisionNonce: "never-nonce", Now: now, LifetimeSeconds: 0,
	})
	if err != nil || never.ExpiresAt != nil {
		t.Fatalf("non-expiring request=%#v err=%v", never, err)
	}
	if err := persistent.MarkNotification(ctx, never.ID, "failed", "", now); err != nil {
		t.Fatal(err)
	}
	expired, err := persistent.ExpireRequests(ctx, now.Add(6*time.Second), 10)
	if err != nil || len(expired) != 1 || expired[0].ID != request.ID {
		t.Fatalf("expired=%#v err=%v", expired, err)
	}
	farFuture := now.AddDate(1000, 0, 0)
	if pending, err := persistent.PendingNotifications(ctx, farFuture, 30*time.Second, 10); err != nil || len(pending) != 1 || pending[0].ID != never.ID {
		t.Fatalf("non-expiring retries=%#v err=%v", pending, err)
	}
	snapshot, err = persistent.OperatorSnapshot(ctx, farFuture)
	if err != nil || len(snapshot.PendingRequests) != 1 || snapshot.PendingRequests[0]["id"] != never.ID {
		t.Fatalf("non-expiring snapshot=%#v err=%v", snapshot.PendingRequests, err)
	}
	if _, present := snapshot.PendingRequests[0]["expires_at"]; present {
		t.Fatal("non-expiring request exposed an expiration")
	}
	if _, _, err := persistent.CreateRequest(ctx, CreateRequestParams{LifetimeSeconds: -1}); err == nil || err.Error() != "request_lifetime_invalid" {
		t.Fatalf("negative request lifetime error=%v", err)
	}
	var expiryAudits int
	if err := persistent.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events WHERE event_type='request.expired' AND object_id=?`, request.ID).Scan(&expiryAudits); err != nil || expiryAudits != 1 {
		t.Fatalf("expiry audit count=%d err=%v", expiryAudits, err)
	}
}

func TestExcludedServiceWritesNoAuthorizationEventsButStillDecides(t *testing.T) {
	ctx := context.Background()
	store, err := Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	public, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1_787_880_000, 0).UTC()
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},
		Audit:  config.AuditConfig{ExcludedEventServices: []string{"quiet"}},
		Agents: []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(public)}}},
		Services: []config.ServiceConfig{
			{ID: "quiet", DisplayName: "Quiet", Enabled: true, ServiceTokens: []config.Secret{"quiet-service-token"}, CallbackOrigin: "https://quiet.example.test", ValidationCallbackToken: "quiet-callback-token"},
			{ID: "loud", DisplayName: "Loud", Enabled: true, ServiceTokens: []config.Secret{"loud-service-token"}, CallbackOrigin: "https://loud.example.test", ValidationCallbackToken: "loud-callback-token"},
		},
	}
	if err := store.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	quiet, err := store.AuthenticateService(ctx, "quiet-service-token")
	if err != nil {
		t.Fatal(err)
	}
	loud, err := store.AuthenticateService(ctx, "loud-service-token")
	if err != nil {
		t.Fatal(err)
	}
	principal := identity.Principal{AgentID: "agent-a", SessionFingerprint: "fingerprint"}
	payload := []byte(`{"resource":"status"}`)

	// An excluded service still reaches a real decision: this deny is identical
	// to the one the unexcluded service gets, it simply leaves no audit row.
	denied, err := store.Authorize(ctx, quiet, principal, domain.ScopeAgent, "quiet.read", payload, "corr", now)
	if err != nil || denied.Allowed || denied.Reason != "no_matching_grant" {
		t.Fatalf("excluded deny: %#v err=%v", denied, err)
	}
	if got := countAuthorizationEvents(t, store, "quiet"); got != 0 {
		t.Fatalf("excluded service wrote %d events on deny, want 0", got)
	}

	// The suppression list covers denials too, not only repeated allows.
	// Asserted explicitly so the loss is visible if this is ever revisited.
	if _, err := store.Authorize(ctx, loud, principal, domain.ScopeAgent, "loud.read", payload, "corr", now); err != nil {
		t.Fatal(err)
	}
	if got := countAuthorizationEvents(t, store, "loud"); got != 1 {
		t.Fatalf("unexcluded service wrote %d events, want 1", got)
	}

	ttl := int64(3600)
	requested := domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &ttl}
	validation := domain.ValidationResponse{
		Valid: true, CanonicalType: "quiet.read", CanonicalPayload: json.RawMessage(`{"resource":"status"}`), RequestedOption: requested,
		Display: domain.Display{Title: "Quiet read", Summary: "Read status"},
	}
	request, _, err := store.CreateRequest(ctx, CreateRequestParams{
		Principal: principal, Service: quiet, Origin: "agent", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "test", ServiceID: "quiet", Type: "quiet.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeAgent, TTLSeconds: &ttl},
		RawPayload: payload, Requested: requested, CanonicalPayload: payload, Validation: validation,
		DecisionNonce: "nonce", Now: now, LifetimeSeconds: int64(time.Hour / time.Second),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, grant, err := store.Decide(ctx, request.ID, "nonce", "human-1", requested, true, now.Add(time.Minute)); err != nil || grant == nil {
		t.Fatalf("approve: grant=%#v err=%v", grant, err)
	}
	allowed, err := store.Authorize(ctx, quiet, principal, domain.ScopeAgent, "quiet.read", payload, "corr", now.Add(2*time.Minute))
	if err != nil || !allowed.Allowed || allowed.GrantID == "" {
		t.Fatalf("excluded allow: %#v err=%v", allowed, err)
	}
	if got := countAuthorizationEvents(t, store, "quiet"); got != 0 {
		t.Fatalf("excluded service wrote %d events on allow, want 0", got)
	}

	// Suppression is the audit row only; the grant itself is still durable.
	if err := store.RecordAuthorizationFailure(ctx, "quiet", "agent-a", domain.ScopeAgent, "request_attestation_invalid", "corr", now); err != nil {
		t.Fatal(err)
	}
	if got := countAuthorizationEvents(t, store, "quiet"); got != 0 {
		t.Fatalf("excluded service recorded %d failures, want 0", got)
	}
}

func countAuthorizationEvents(t *testing.T, store *Store, serviceID string) int {
	t.Helper()
	var total int
	if err := store.db.QueryRow(`SELECT COUNT(*) FROM authorization_events WHERE service_id=?`, serviceID).Scan(&total); err != nil {
		t.Fatal(err)
	}
	return total
}
