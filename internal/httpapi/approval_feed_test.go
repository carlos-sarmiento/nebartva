package httpapi

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestApprovalReaderMetadataLifecycleAndRoleSeparation(t *testing.T) {
	channel := domain.Channel{Adapter: "ikat", Target: "00000000-0000-7000-8000-0000000000c1"}
	ikat := &config.IkatConfig{BaseURL: "https://chat-fixture.example/prefix?discard=1#discard", BotUserID: "fixture", BotToken: config.Secret(strings.Repeat("b", 32))}
	for _, tc := range []struct {
		name    string
		channel domain.Channel
		ikat    *config.IkatConfig
		present bool
	}{
		{"verified channel retained by release", channel, ikat, true},
		{"missing channel omitted", domain.Channel{}, ikat, false},
		{"non-Ikat channel omitted", domain.Channel{Adapter: "other", Target: channel.Target}, ikat, false},
		{"malformed channel omitted", domain.Channel{Adapter: "ikat", Target: "not-a-uuid"}, ikat, false},
		{"missing configured origin omitted", channel, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) { testApprovalReaderMetadataLifecycle(t, tc.channel, tc.ikat, tc.present) })
	}
}

func testApprovalReaderMetadataLifecycle(t *testing.T, channel domain.Channel, ikat *config.IkatConfig, originPresent bool) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	pub, _, _ := ed25519.GenerateKey(nil)
	readerToken := strings.Repeat("r", 32)
	serviceToken := strings.Repeat("s", 32)
	callback := strings.Repeat("c", 32)
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://authority-fixture.example"}, ApprovalReaders: config.ApprovalReaders{"wallboard": {Token: config.Secret(readerToken)}}, Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))}, Agents: []config.AgentConfig{{ID: "fixture-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}}, Services: []config.ServiceConfig{{ID: "fixture-service", DisplayName: "Fixture", Enabled: true, ServiceTokens: []config.Secret{config.Secret(serviceToken)}, CallbackOrigin: "https://service-fixture.example", ValidationCallbackToken: config.Secret(callback)}}}
	cfg.Channels.Ikat = ikat
	db, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	a := authority.New(cfg, db)
	server, err := New(cfg, a)
	if err != nil {
		t.Fatal(err)
	}
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	standing := true
	payload := json.RawMessage("{\"excluded_private_payload\":true}")
	req, _, err := db.CreateRequest(ctx, store.CreateRequestParams{Principal: identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "excluded_session_fingerprint"}, Service: domain.Service{ID: "fixture-service"}, Origin: "service", Channel: channel, Input: domain.GrantRequestInput{Purpose: "Synthetic approval purpose", Type: "fixture.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "fixture.read", CanonicalPayload: payload, AdditionalData: json.RawMessage("{\"excluded_additional_data\":true}"), RequestedOption: option, Display: domain.Display{Title: "Synthetic approval"}}, DecisionNonce: "preserved_nonce", Now: now, LifetimeSeconds: 3600})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, token string, public bool) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, path, strings.NewReader("{}"))
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		request.Header.Set("X-Auth-Subject", "fixture-human")
		out := httptest.NewRecorder()
		h := server.ServiceHandler()
		if public {
			h = server.PublicHandler()
		}
		h.ServeHTTP(out, request)
		return out
	}
	// Only the configured origin survives; path/query/action fragments cannot escape.
	cfg.Server.PublicOrigin = "https://authority-fixture.example/subpath?excluded_private_link=1#action"
	valid := call(http.MethodGet, "/v1/approvals/pending", readerToken, false)
	if valid.Code != 200 {
		t.Fatalf("status=%d body=%s", valid.Code, valid.Body.String())
	}
	if valid.Header().Get("Cache-Control") != "no-store" || valid.Header().Get("Vary") != "Authorization" {
		t.Fatal("cache boundary missing")
	}
	var body authority.ApprovalReadSnapshot
	decoder := json.NewDecoder(valid.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&body); err != nil {
		t.Fatal(err)
	}
	if originPresent {
		if body.Items[0].OriginChannel == nil || body.Items[0].OriginChannel.Kind != "ikat" || body.Items[0].OriginChannel.ID != channel.Target || body.Items[0].OriginChannel.URL != "https://chat-fixture.example/channels/"+channel.Target {
			t.Fatal("verified channel origin missing")
		}
	} else if body.Items[0].OriginChannel != nil || strings.Contains(valid.Body.String(), `"origin_channel"`) {
		t.Fatal("unverified origin must be omitted, not null or guessed")
	}
	if body.SchemaVersion != 1 || body.Scope.Kind != "operator-pending" || body.Scope.ReaderID != "wallboard" || len(body.Items) != 1 || body.Items[0].ID != req.ID || body.Items[0].URL != "https://authority-fixture.example/operator/" {
		t.Fatalf("metadata=%#v", body)
	}
	raw, _ := json.Marshal(body)
	for _, excluded := range []string{readerToken, serviceToken, callback, "fixture@example.test", "decision_nonce", "csrf", "options", "additional_data", "session_fingerprint", "excluded_private_payload", "canonical_payload", "active_grants"} {
		if strings.Contains(string(raw), excluded) {
			t.Fatal("excluded data escaped feed")
		}
	}
	// Repeated reads cannot replace the nonce; the original decision still works.
	if out := call(http.MethodGet, "/v1/approvals/pending", readerToken, false); out.Code != 200 {
		t.Fatal("repeat failed")
	}
	_, grant, err := db.Decide(ctx, req.ID, "preserved_nonce", "fixture-human", option, true, now)
	if err != nil || grant == nil {
		t.Fatal("read changed decision nonce")
	}
	resolved := call(http.MethodGet, "/v1/approvals/pending", readerToken, false)
	var empty authority.ApprovalReadSnapshot
	if err = json.Unmarshal(resolved.Body.Bytes(), &empty); err != nil || len(empty.Items) != 0 || empty.Items == nil {
		t.Fatal("resolved request remains or empty is unproven")
	}
	_, releaseID, err := db.ReleaseServiceGrant(ctx, grant.ID, "fixture-service", identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "excluded_session_fingerprint"}, now)
	if err != nil || releaseID == "" {
		t.Fatal("standing release fixture failed")
	}
	if err = db.IssueReleaseOperatorNonce(ctx, releaseID, "preserved-release-nonce"); err != nil {
		t.Fatal(err)
	}
	var releasing authority.ApprovalReadSnapshot
	if out := call(http.MethodGet, "/v1/approvals/pending", readerToken, false); json.Unmarshal(out.Body.Bytes(), &releasing) != nil || len(releasing.Items) != 1 || releasing.Items[0].Kind != "release" {
		t.Fatal("actionable release missing")
	}
	if originPresent {
		if releasing.Items[0].OriginChannel == nil || *releasing.Items[0].OriginChannel != *body.Items[0].OriginChannel {
			t.Fatal("release must retain original grant-request channel")
		}
	} else {
		releaseResponse := call(http.MethodGet, "/v1/approvals/pending", readerToken, false)
		if releasing.Items[0].OriginChannel != nil || strings.Contains(releaseResponse.Body.String(), `"origin_channel"`) {
			t.Fatal("release must omit unverified original channel")
		}
	}
	if err = db.DecideGrantRelease(ctx, releaseID, "preserved-release-nonce", "fixture-human", true, now); err != nil {
		t.Fatal("read changed release nonce")
	}
	var released authority.ApprovalReadSnapshot
	if out := call(http.MethodGet, "/v1/approvals/pending", readerToken, false); json.Unmarshal(out.Body.Bytes(), &released) != nil || len(released.Items) != 0 {
		t.Fatal("resolved release remains")
	}
	for _, token := range []string{"", serviceToken, callback, strings.Repeat("w", 32)} {
		if out := call(http.MethodGet, "/v1/approvals/pending", token, false); out.Code != 401 {
			t.Fatal("foreign role authorized read")
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodHead, http.MethodDelete} {
		if out := call(method, "/v1/approvals/pending", readerToken, false); out.Code != 405 {
			t.Fatal("read role accepted invalid method")
		}
	}
	if out := call(http.MethodGet, "/v1/approvals/pending?subject=other", readerToken, false); out.Code != 400 {
		t.Fatal("client scope filter accepted")
	}
	if out := call(http.MethodGet, "/v1/approvals/pending", readerToken, true); out.Code != 404 {
		t.Fatal("feed exposed on public handler")
	}
	mcpRequest := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"release_grant","arguments":{"grant_id":"fixture-grant"}}}`))
	mcpRequest.Header.Set("Authorization", "Bearer "+readerToken)
	mcpRequest.Header.Set("Agent-Session", readerToken)
	mcpResponse := httptest.NewRecorder()
	server.PublicHandler().ServeHTTP(mcpResponse, mcpRequest)
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if json.Unmarshal(mcpResponse.Body.Bytes(), &rpc) != nil || !rpc.Result.IsError {
		t.Fatal("reader authorized MCP mutation")
	}
	for _, route := range []struct{ method, path string }{{http.MethodPost, "/v1/grant-requests"}, {http.MethodGet, "/v1/grant-requests/" + req.ID}, {http.MethodGet, "/v1/grants/" + grant.ID}, {http.MethodPost, "/v1/grants/" + grant.ID + "/release"}, {http.MethodPost, "/operator/api/decisions"}} {
		if out := call(route.method, route.path, readerToken, route.path == "/mcp" || strings.HasPrefix(route.path, "/operator/")); out.Code < 400 {
			t.Fatalf("read role boundary route=%s status=%d body=%s", route.path, out.Code, out.Body.String())
		}
	}
}

func TestApprovalFeedEscapedJSONByteCeilingIsHonestAndUnavailableIsNotEmpty(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	pub, _, _ := ed25519.GenerateKey(nil)
	token := strings.Repeat("r", 32)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Server: config.ServerConfig{PublicOrigin: "https://fixture.example"}, ApprovalReaders: config.ApprovalReaders{"wallboard": {Token: config.Secret(token)}}, Agents: []config.AgentConfig{{ID: "fixture-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}}, Services: []config.ServiceConfig{{ID: "fixture-service", DisplayName: "Fixture", Enabled: true, ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, CallbackOrigin: "https://service.example", ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}}}
	db, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	standing := true
	for i := 0; i < 201; i++ {
		payload := json.RawMessage(fmt.Sprintf("{\"fixture\":%d}", i))
		_, _, err = db.CreateRequest(ctx, store.CreateRequestParams{Principal: identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "fixture-session"}, Service: domain.Service{ID: "fixture-service"}, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "fixture"}, Input: domain.GrantRequestInput{Purpose: strings.Repeat("<", 1000), Type: "fixture.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "fixture.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: strings.Repeat("<", 500)}}, DecisionNonce: "fixture-nonce", Now: now, LifetimeSeconds: 3600})
		if err != nil {
			t.Fatal(err)
		}
	}
	server, err := New(cfg, authority.New(cfg, db))
	if err != nil {
		t.Fatal(err)
	}
	call := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/v1/approvals/pending", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		out := httptest.NewRecorder()
		server.ServiceHandler().ServeHTTP(out, req)
		return out
	}
	out := call()
	var body authority.ApprovalReadSnapshot
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &body) != nil {
		t.Fatal("bounded read failed")
	}
	if out.Body.Len() > 524288 || !body.Truncated || len(body.Items) == 0 || len(body.Items) >= 200 {
		t.Fatalf("dishonest JSON byte bound: bytes=%d rows=%d partial=%v", out.Body.Len(), len(body.Items), body.Truncated)
	}
	for _, item := range body.Items {
		if len(item.Title) != 500 || len(item.Purpose) != 1000 {
			t.Fatal("metadata was silently shortened instead of bounding item coverage")
		}
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	failed := call()
	if failed.Code != 503 || strings.Contains(failed.Body.String(), "items") || strings.Contains(failed.Body.String(), token) {
		t.Fatal("datastore outage became quiet or leaked a credential")
	}
}

func TestApprovalReaderNonExpiringPendingRequestIsVisibleWithoutExpiryField(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	pub, _, _ := ed25519.GenerateKey(nil)
	token := strings.Repeat("r", 32)
	cfg := &config.Config{Identity: config.IdentityConfig{SessionFingerprintKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}, Server: config.ServerConfig{PublicOrigin: "https://fixture.example"}, ApprovalReaders: config.ApprovalReaders{"wallboard": {Token: config.Secret(token)}}, Agents: []config.AgentConfig{{ID: "fixture-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}}, Services: []config.ServiceConfig{{ID: "fixture-service", DisplayName: "Fixture", Enabled: true, ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, CallbackOrigin: "https://service.example", ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}}}
	db, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err = db.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
	standing := true
	seed := func(index, lifetime int64) domain.Request {
		t.Helper()
		payload := json.RawMessage(fmt.Sprintf("{\"fixture\":%d}", index))
		req, _, err := db.CreateRequest(ctx, store.CreateRequestParams{Principal: identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "fixture-session"}, Service: domain.Service{ID: "fixture-service"}, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "fixture"}, Input: domain.GrantRequestInput{Purpose: "Synthetic no-deadline approval", Type: "fixture.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "fixture.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: "Fixture approval"}}, DecisionNonce: "unchanged-fixture-nonce", Now: now.Add(-48 * time.Hour), LifetimeSeconds: lifetime})
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	unlimited := seed(1, 0)
	expired := seed(2, 3600)
	if unlimited.ExpiresAt != nil || expired.ExpiresAt == nil {
		t.Fatal("invalid native fixture")
	}
	rows, err := db.PendingApprovalFeed(ctx, now, 201)
	if err != nil || len(rows) != 1 || rows[0].ID != unlimited.ID || rows[0].ExpiresAt != nil {
		t.Fatal("store omitted unlimited request or projected zero as an expiry")
	}
	a := authority.New(cfg, db)
	server, err := New(cfg, a)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/v1/approvals/pending", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	out := httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(out, req)
	var body struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if out.Code != 200 || json.Unmarshal(out.Body.Bytes(), &body) != nil || len(body.Items) != 1 {
		t.Fatal("unlimited approval not visible on real read route")
	}
	if _, exists := body.Items[0]["expires_at"]; exists {
		t.Fatal("absent expiry fabricated into HTTP contract")
	}
	if strings.Contains(out.Body.String(), expired.ID) || strings.Contains(out.Body.String(), "1970-") {
		t.Fatal("expired approval or epoch sentinel escaped projection")
	}
	if _, _, err = db.Decide(ctx, unlimited.ID, "unchanged-fixture-nonce", "fixture@example.test", option, true, now); err != nil {
		t.Fatal("read mutated original decision nonce or expiry semantics")
	}
	resolved := httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(resolved, req)
	if resolved.Code != 200 || json.Unmarshal(resolved.Body.Bytes(), &body) != nil || len(body.Items) != 0 {
		t.Fatal("resolved unlimited approval stayed visible")
	}
}
