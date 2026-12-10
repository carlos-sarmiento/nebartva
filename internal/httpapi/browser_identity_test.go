package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/channel"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

const (
	testOperatorHost   = "nebartva.example.test"
	testOperatorOrigin = "https://nebartva.example.test"
	testIssuer         = "https://id.example.test"
)

func testBrowser() config.BrowserConfig {
	return config.BrowserConfig{Host: testOperatorHost, Issuer: testIssuer, TrustedProxyIPs: []string{"127.0.0.1"}, AllowedGroups: []string{"admins"}}
}

// asOperator makes request look like the auth gateway forwarded a verified human
// in the admins group from the trusted proxy peer.
func asOperator(request *http.Request, subject, session string) {
	request.Host = testOperatorHost
	request.RemoteAddr = "127.0.0.1:4321"
	request.Header.Set("X-Auth-Kind", "human")
	request.Header.Set("X-Auth-Issuer", testIssuer)
	request.Header.Set("X-Auth-Subject", subject)
	request.Header.Set("X-Auth-Session", session)
	request.Header.Set("X-Auth-Groups", "admins")
}

// withCSRF adds an exact same-origin Origin and a token minted for subject
// and session.
func withCSRF(server *Server, request *http.Request, subject, session string) {
	request.Header.Set("Origin", testOperatorOrigin)
	request.Header.Set(csrfHeader, server.csrfToken(operator{Subject: subject, Session: session}, time.Now()))
}

func newBrowserServer(t *testing.T, cfg *config.Config) *Server {
	t.Helper()
	server, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

// probe answers 200 with the admitted principal, standing in for the API.
func probeHandler(server *Server) http.Handler {
	return server.operatorMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, _ := operatorFrom(r.Context())
		writeJSON(w, http.StatusOK, map[string]string{"principal": identity.Principal, "name": identity.Name, "display": identity.Display()})
	}))
}

func TestOperatorIdentityRequiresTheVerifiedGatewayHuman(t *testing.T) {
	server := newBrowserServer(t, &config.Config{Browser: testBrowser()})
	handler := probeHandler(server)
	serve := func(mutate func(*http.Request)) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, testOperatorOrigin+"/operator/api/snapshot", nil)
		asOperator(request, "00000000-0000-7000-8000-000000000001", "session-1")
		if mutate != nil {
			mutate(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := serve(nil); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"principal":"human:00000000-0000-7000-8000-000000000001"`) || !strings.Contains(response.Body.String(), `"display":"User 00000000"`) {
		t.Fatalf("verified operator: %d %s", response.Code, response.Body.String())
	}
	for name, mutate := range map[string]func(*http.Request){
		"untrusted peer": func(r *http.Request) { r.RemoteAddr = "127.0.0.2:4321" },
		"forwarded client is not peer": func(r *http.Request) {
			r.RemoteAddr = "10.0.0.9:4321"
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			r.Header.Set("X-Real-Ip", "127.0.0.1")
		},
		"unparseable peer":              func(r *http.Request) { r.RemoteAddr = "proxy" },
		"wrong issuer":                  func(r *http.Request) { r.Header.Set("X-Auth-Issuer", "https://evil.example.test") },
		"issuer trailing slash":         func(r *http.Request) { r.Header.Set("X-Auth-Issuer", testIssuer+"/") },
		"missing issuer":                func(r *http.Request) { r.Header.Del("X-Auth-Issuer") },
		"agent kind":                    func(r *http.Request) { r.Header.Set("X-Auth-Kind", "agent") },
		"service kind":                  func(r *http.Request) { r.Header.Set("X-Auth-Kind", "service") },
		"missing kind":                  func(r *http.Request) { r.Header.Del("X-Auth-Kind") },
		"duplicate kind":                func(r *http.Request) { r.Header.Add("X-Auth-Kind", "human") },
		"missing subject":               func(r *http.Request) { r.Header.Del("X-Auth-Subject") },
		"empty subject":                 func(r *http.Request) { r.Header.Set("X-Auth-Subject", "") },
		"duplicate subject":             func(r *http.Request) { r.Header.Add("X-Auth-Subject", "other") },
		"padded subject":                func(r *http.Request) { r.Header.Set("X-Auth-Subject", " operator") },
		"missing session":               func(r *http.Request) { r.Header.Del("X-Auth-Session") },
		"duplicate session":             func(r *http.Request) { r.Header.Add("X-Auth-Session", "session-2") },
		"native authorization":          func(r *http.Request) { r.Header.Set("Authorization", "Bearer token") },
		"agent session":                 func(r *http.Request) { r.Header.Set("Agent-Session", "token") },
		"request attestation":           func(r *http.Request) { r.Header.Set("Nebartva-Request", "a.b.c") },
		"missing groups":                func(r *http.Request) { r.Header.Del("X-Auth-Groups") },
		"duplicate groups":              func(r *http.Request) { r.Header.Add("X-Auth-Groups", "admins") },
		"trailing empty group":          func(r *http.Request) { r.Header.Set("X-Auth-Groups", "admins,") },
		"leading empty group":           func(r *http.Request) { r.Header.Set("X-Auth-Groups", ",admins") },
		"repeated group":                func(r *http.Request) { r.Header.Set("X-Auth-Groups", "admins,admins") },
		"spaced group list":             func(r *http.Request) { r.Header.Set("X-Auth-Groups", "staff, admins") },
		"group grammar":                 func(r *http.Request) { r.Header.Set("X-Auth-Groups", "admins,st/aff") },
		"overlong group":                func(r *http.Request) { r.Header.Set("X-Auth-Groups", "admins,"+strings.Repeat("g", 65)) },
		"too many groups":               func(r *http.Request) { r.Header.Set("X-Auth-Groups", manyGroups(33)) },
		"retired forwarded-user header": func(r *http.Request) { r.Header = http.Header{"X-Forwarded-User": {"operator@example.test"}} },
	} {
		response := serve(mutate)
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), `"authentication_required"`) {
			t.Fatalf("%s: %d %s", name, response.Code, response.Body.String())
		}
	}
	for name, groups := range map[string]string{
		"no groups":        "",
		"other group":      "staff",
		"case sensitive":   "Admins",
		"prefix only":      "admin",
		"thirty-two other": manyGroups(32),
	} {
		response := serve(func(r *http.Request) { r.Header.Set("X-Auth-Groups", groups) })
		if response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), `"group_not_allowed"`) {
			t.Fatalf("%s: %d %s", name, response.Code, response.Body.String())
		}
	}
	if response := serve(func(r *http.Request) { r.Header.Set("X-Auth-Groups", "staff,admins,ops") }); response.Code != http.StatusOK {
		t.Fatalf("member among other groups: %d", response.Code)
	}
	// A forwarded X-Forwarded-User is never an identity, even with a valid one.
	if response := serve(func(r *http.Request) { r.Header.Set("X-Forwarded-User", "someone-else@example.test") }); response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "human:00000000") {
		t.Fatalf("forwarded user changed identity: %d %s", response.Code, response.Body.String())
	}
	// The Host is not a trust boundary: from the trusted proxy peer every Host
	// is accepted, because Nebartva is reachable only through the reverse
	// proxy. Only the exact socket peer is checked (the "untrusted peer" and
	// "forwarded client is not peer" cases above still have to be 401).
	for name, host := range map[string]string{
		"alias host":           "nebartva-internal.example.test",
		"unrelated host":       "other.example.test",
		"configured host:port": testOperatorHost + ":8443",
		"default port":         testOperatorHost + ":443",
		"uppercase host":       "Nebartva.Example.Test",
		"proxy ip":             "192.0.2.2",
		"localhost":            "localhost:8080",
		"empty host":           "",
	} {
		response := serve(func(r *http.Request) { r.Host = host })
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "human:00000000") {
			t.Fatalf("%s accepted from the trusted proxy peer: %d %s", name, response.Code, response.Body.String())
		}
	}
	// With the Host gone the socket peer is the whole boundary, so it has to be
	// the real one: nothing on this listener rewrites RemoteAddr from
	// forwarded headers. A client IP in X-Forwarded-For therefore neither
	// forgives an untrusted peer (the "right host forged via" case below) nor
	// penalises the proxy, whose requests always carry one.
	for name, mutate := range map[string]func(*http.Request){
		"client ip forwarded": func(r *http.Request) {
			r.Header.Set("X-Forwarded-For", "203.0.113.9")
			r.Header.Set("X-Real-Ip", "203.0.113.9")
		},
		"empty forwarded chain": func(r *http.Request) { r.Header.Set("X-Forwarded-For", "") },
	} {
		response := serve(mutate)
		if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "human:00000000") {
			t.Fatalf("%s from the trusted proxy peer: %d %s", name, response.Code, response.Body.String())
		}
	}
	// A Host that matches the configured one never substitutes for the peer:
	// an untrusted socket peer with the exactly right Host is still refused.
	for name, mutate := range map[string]func(*http.Request){
		"right host wrong peer": func(r *http.Request) { r.Host = testOperatorHost; r.RemoteAddr = "127.0.0.2:4321" },
		"right host forged via": func(r *http.Request) {
			r.Host = testOperatorHost
			r.RemoteAddr = "10.0.0.9:4321"
			r.Header.Set("X-Forwarded-For", "127.0.0.1")
			r.Header.Set("X-Real-Ip", "127.0.0.1")
		},
		"wrong host wrong peer": func(r *http.Request) { r.Host = "other.example.test"; r.RemoteAddr = "127.0.0.2:4321" },
	} {
		response := serve(mutate)
		if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "authentication_required") {
			t.Fatalf("%s: %d %s", name, response.Code, response.Body.String())
		}
	}
}

func manyGroups(count int) string {
	groups := make([]string, count)
	for i := range groups {
		groups[i] = "group-" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26))
	}
	return strings.Join(groups, ",")
}

func TestOperatorAllowedGroupsMatchAnyAndEmptyAdmitsNobody(t *testing.T) {
	member := func(cfg *config.Config, groups string) int {
		request := httptest.NewRequest(http.MethodGet, testOperatorOrigin+"/operator/api/snapshot", nil)
		asOperator(request, "operator", "session-1")
		request.Header.Set("X-Auth-Groups", groups)
		response := httptest.NewRecorder()
		probeHandler(newBrowserServer(t, cfg)).ServeHTTP(response, request)
		return response.Code
	}
	several := testBrowser()
	several.AllowedGroups = []string{"admins", "operators"}
	if code := member(&config.Config{Browser: several}, "operators"); code != http.StatusOK {
		t.Fatalf("second listed group: %d", code)
	}
	for name, groups := range map[string][]string{"empty": {}, "missing": nil} {
		browser := testBrowser()
		browser.AllowedGroups = groups
		if code := member(&config.Config{Browser: browser}, "admins"); code != http.StatusForbidden {
			t.Fatalf("%s allowed_groups admitted a human: %d", name, code)
		}
	}
	// An unconfigured browser block trusts nobody.
	if code := member(&config.Config{}, "admins"); code != http.StatusUnauthorized {
		t.Fatalf("unconfigured browser admitted a human: %d", code)
	}
}

func TestOperatorDisplayNameIsStrictlyDecodedDisplayText(t *testing.T) {
	for raw, want := range map[string]string{
		"Carlos%20Sarmiento":          "Carlos Sarmiento",
		"%E6%9D%8E%E5%B0%8F%E9%BE%99": "李小龙",
		"Ann+Lee":                     "Ann+Lee",
		"Bad%zz":                      "",
		"Line%0ABreak":                "",
		"Zero%E2%80%8BWidth":          "",
		"%FF":                         "",
		"%20padded":                   "",
		strings.Repeat("a", 257):      "",
		"":                            "",
	} {
		header := http.Header{}
		if raw != "" {
			header.Set("X-Auth-Name", raw)
		}
		if got := displayName(header); got != want {
			t.Fatalf("%q decoded to %q, want %q", raw, got, want)
		}
	}
	if got := displayName(http.Header{"X-Auth-Name": {"One", "Two"}}); got != "" {
		t.Fatalf("repeated name used: %q", got)
	}
	// The name never changes the principal.
	server := newBrowserServer(t, &config.Config{Browser: testBrowser()})
	request := httptest.NewRequest(http.MethodGet, testOperatorOrigin+"/operator/api/snapshot", nil)
	asOperator(request, "operator", "session-1")
	request.Header.Set("X-Auth-Name", "admin%3Ahuman%3Aother")
	response := httptest.NewRecorder()
	probeHandler(server).ServeHTTP(response, request)
	if !strings.Contains(response.Body.String(), `"principal":"human:operator"`) || !strings.Contains(response.Body.String(), `"name":"admin:human:other"`) {
		t.Fatalf("name altered identity: %s", response.Body.String())
	}
}

func TestOperatorWritesRequireSameOriginSessionBoundCSRF(t *testing.T) {
	server := newBrowserServer(t, &config.Config{Browser: testBrowser()})
	handler := server.operatorMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !server.validCSRF(r) {
			writeError(w, http.StatusForbidden, "csrf_invalid")
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}))
	other := newBrowserServer(t, &config.Config{Browser: testBrowser()})
	token := func(subject, session string, issued time.Time) string {
		return server.csrfToken(operator{Subject: subject, Session: session}, issued)
	}
	serve := func(mutate func(*http.Request)) int {
		request := httptest.NewRequest(http.MethodPost, testOperatorOrigin+"/operator/api/decisions", strings.NewReader("{}"))
		asOperator(request, "operator", "session-1")
		request.Header.Set("Origin", testOperatorOrigin)
		request.Header.Set(csrfHeader, token("operator", "session-1", time.Now()))
		if mutate != nil {
			mutate(request)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response.Code
	}
	if code := serve(nil); code != http.StatusOK {
		t.Fatalf("valid write: %d", code)
	}
	if code := serve(func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-origin") }); code != http.StatusOK {
		t.Fatalf("same-origin fetch metadata: %d", code)
	}
	for name, mutate := range map[string]func(*http.Request){
		"missing token":       func(r *http.Request) { r.Header.Del(csrfHeader) },
		"duplicate token":     func(r *http.Request) { r.Header.Add(csrfHeader, r.Header.Get(csrfHeader)) },
		"other login session": func(r *http.Request) { r.Header.Set(csrfHeader, token("operator", "session-2", time.Now())) },
		"other subject":       func(r *http.Request) { r.Header.Set(csrfHeader, token("someone", "session-1", time.Now())) },
		"other server key": func(r *http.Request) {
			r.Header.Set(csrfHeader, other.csrfToken(operator{Subject: "operator", Session: "session-1"}, time.Now()))
		},
		"expired token": func(r *http.Request) {
			r.Header.Set(csrfHeader, token("operator", "session-1", time.Now().Add(-csrfLifetime-time.Minute)))
		},
		"future token": func(r *http.Request) {
			r.Header.Set(csrfHeader, token("operator", "session-1", time.Now().Add(time.Hour)))
		},
		"tampered timestamp": func(r *http.Request) {
			r.Header.Set(csrfHeader, strings.Replace(r.Header.Get(csrfHeader), "v1.", "v1.1", 1))
		},
		"tampered mac": func(r *http.Request) {
			r.Header.Set(csrfHeader, r.Header.Get(csrfHeader)[:len(r.Header.Get(csrfHeader))-2]+"AA")
		},
		"wrong version": func(r *http.Request) {
			r.Header.Set(csrfHeader, strings.Replace(r.Header.Get(csrfHeader), "v1.", "v2.", 1))
		},
		"legacy cookie only": func(r *http.Request) {
			r.Header.Set(csrfHeader, "fixture")
			r.AddCookie(&http.Cookie{Name: "nebartva_csrf", Value: "fixture"})
		},
		"missing origin":         func(r *http.Request) { r.Header.Del("Origin") },
		"cross origin":           func(r *http.Request) { r.Header.Set("Origin", "https://evil.example.test") },
		"sibling origin":         func(r *http.Request) { r.Header.Set("Origin", "https://other.example.test") },
		"http origin":            func(r *http.Request) { r.Header.Set("Origin", "http://"+testOperatorHost) },
		"origin with path":       func(r *http.Request) { r.Header.Set("Origin", testOperatorOrigin+"/") },
		"null origin":            func(r *http.Request) { r.Header.Set("Origin", "null") },
		"duplicate origin":       func(r *http.Request) { r.Header.Add("Origin", testOperatorOrigin) },
		"cross-site metadata":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"same-site metadata":     func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"user-initiated request": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") },
	} {
		if code := serve(mutate); code != http.StatusForbidden {
			t.Fatalf("%s: %d", name, code)
		}
	}
	// A valid CSRF token never substitutes for the verified identity.
	if code := serve(func(r *http.Request) { r.Header.Del("X-Auth-Session") }); code != http.StatusUnauthorized {
		t.Fatalf("token without session: %d", code)
	}
}

// attributionAdapter captures channel settlement attribution.
type attributionAdapter struct {
	settled, released []string
}

func (*attributionAdapter) Name() string { return "recording" }
func (*attributionAdapter) Publish(context.Context, domain.Request, string) (string, error) {
	return "message-1", nil
}
func (a *attributionAdapter) Settle(_ context.Context, _ domain.Request, state, actor string) error {
	a.settled = append(a.settled, state+" by "+actor)
	return nil
}
func (*attributionAdapter) PublishRelease(context.Context, domain.GrantReleaseRequest, string) (string, error) {
	return "message-2", nil
}
func (a *attributionAdapter) SettleRelease(_ context.Context, _ domain.GrantReleaseRequest, state, actor string) error {
	a.released = append(a.released, state+" by "+actor)
	return nil
}
func (*attributionAdapter) ParseInteraction([]byte) (channel.Interaction, error) {
	return channel.Interaction{}, channel.ErrInteraction
}

func TestOperatorDecisionsAreAttributedToTheStableHumanPrincipal(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	pub, _, _ := ed25519.GenerateKey(nil)
	cfg := &config.Config{
		Server:   config.ServerConfig{PublicOrigin: "https://authority.example.test"},
		Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("f", 32))))},
		Browser:  testBrowser(),
		Agents:   []config.AgentConfig{{ID: "fixture-agent", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(pub)}}},
		Services: []config.ServiceConfig{{ID: "fixture-service", DisplayName: "Fixture", Enabled: true, ServiceTokens: []config.Secret{config.Secret(strings.Repeat("s", 32))}, CallbackOrigin: "https://service.example.test", ValidationCallbackToken: config.Secret(strings.Repeat("c", 32))}},
	}
	db, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Bootstrap(ctx, cfg, now); err != nil {
		t.Fatal(err)
	}
	adapter := &attributionAdapter{}
	server, err := New(cfg, authority.New(cfg, db, adapter))
	if err != nil {
		t.Fatal(err)
	}
	const subject = "00000000-0000-7000-8000-000000000001"
	const principal = "human:" + subject
	const encodedName = "Carlos%20Sarmiento"
	const name = "Carlos Sarmiento"
	call := func(method, path string, body any) map[string]any {
		t.Helper()
		var reader *strings.Reader
		if body == nil {
			reader = strings.NewReader("")
		} else {
			encoded, _ := json.Marshal(body)
			reader = strings.NewReader(string(encoded))
		}
		request := httptest.NewRequest(method, testOperatorOrigin+"/operator/api/"+path, reader)
		asOperator(request, subject, "session-1")
		request.Header.Set("X-Auth-Name", encodedName)
		if method == http.MethodPost {
			withCSRF(server, request, subject, "session-1")
		}
		response := httptest.NewRecorder()
		server.PublicHandler().ServeHTTP(response, request)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s: %d %s", method, path, response.Code, response.Body.String())
		}
		if cookies := response.Result().Cookies(); len(cookies) != 0 {
			t.Fatalf("operator API set cookies: %v", cookies)
		}
		var decoded map[string]any
		if err := json.Unmarshal(response.Body.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	newRequest := func(purpose string) domain.Request {
		t.Helper()
		option := domain.Option{Scope: domain.ScopeAgent, Standing: true}
		standing := true
		payload := json.RawMessage(`{"resource":"fixture"}`)
		request, _, err := db.CreateRequest(ctx, store.CreateRequestParams{Principal: identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "fingerprint"}, Service: domain.Service{ID: "fixture-service"}, Origin: "agent", Channel: domain.Channel{Adapter: "recording", Target: "channel-1"}, Input: domain.GrantRequestInput{Purpose: purpose, Type: "fixture.read", Payload: payload, Scope: domain.ScopeAgent, Standing: &standing}, RawPayload: payload, Requested: option, CanonicalPayload: payload, Validation: domain.ValidationResponse{Valid: true, CanonicalType: "fixture.read", CanonicalPayload: payload, RequestedOption: option, Display: domain.Display{Title: purpose}}, DecisionNonce: "channel-nonce-" + purpose, Now: now, LifetimeSeconds: 3600})
		if err != nil {
			t.Fatal(err)
		}
		if err := db.MarkNotification(ctx, request.ID, "delivered", "message-"+purpose, now); err != nil {
			t.Fatal(err)
		}
		return request
	}
	pendingNonce := func(snapshot map[string]any, list, id string) string {
		t.Helper()
		items, _ := snapshot["snapshot"].(map[string]any)[list].([]any)
		for _, item := range items {
			if entry := item.(map[string]any); entry["id"] == id {
				return entry["decision_nonce"].(string)
			}
		}
		t.Fatalf("%s missing %s: %v", list, id, snapshot)
		return ""
	}

	// A decision recorded before the migration keeps its email attribution.
	legacy := newRequest("legacy")
	if _, _, err := db.Decide(ctx, legacy.ID, "channel-nonce-legacy", "operator@example.test", domain.Option{Scope: domain.ScopeAgent, Standing: true}, false, now); err != nil {
		t.Fatal(err)
	}

	approved := newRequest("approve")
	denied := newRequest("deny")
	snapshot := call(http.MethodGet, "snapshot", nil)
	if operatorView := snapshot["operator"].(map[string]any); operatorView["principal"] != principal || operatorView["name"] != name || snapshot["subject"] != nil {
		t.Fatalf("snapshot operator: %v", snapshot["operator"])
	}
	call(http.MethodPost, "decisions", map[string]any{"request_id": approved.ID, "decision_nonce": pendingNonce(snapshot, "pending_requests", approved.ID), "option_index": 0, "approve": true})
	call(http.MethodPost, "decisions", map[string]any{"request_id": denied.ID, "decision_nonce": pendingNonce(snapshot, "pending_requests", denied.ID), "option_index": 0, "approve": false})

	grants, err := db.ActiveGrantsForAgent(ctx, identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "fingerprint"}, now)
	if err != nil || len(grants) != 1 || grants[0].Approver != principal {
		t.Fatalf("grant approver: %#v %v", grants, err)
	}
	label := name + " (" + principal + ")"
	if strings.Join(adapter.settled, "|") != "approved by "+label+"|denied by "+label {
		t.Fatalf("channel attribution: %v", adapter.settled)
	}

	// The release decision and revocation carry the same attribution.
	_, releaseID, err := db.ReleaseGrant(ctx, grants[0].ID, identity.Principal{AgentID: "fixture-agent", SessionFingerprint: "fingerprint"}, now)
	if err != nil || releaseID == "" {
		t.Fatalf("release request: %q %v", releaseID, err)
	}
	if err := db.MarkReleaseNotification(ctx, releaseID, "delivered", "message-release", now); err != nil {
		t.Fatal(err)
	}
	snapshot = call(http.MethodGet, "snapshot", nil)
	call(http.MethodPost, "release-decisions", map[string]any{"request_id": releaseID, "decision_nonce": pendingNonce(snapshot, "pending_releases", releaseID), "approve": false})
	call(http.MethodPost, "revocations", map[string]any{"grant_id": grants[0].ID, "reason": "operator_revocation"})
	if strings.Join(adapter.released, "|") != "denied by "+label {
		t.Fatalf("release channel attribution: %v", adapter.released)
	}

	history := call(http.MethodGet, "requests?limit=100", nil)
	decided := map[string]map[string]any{}
	for _, item := range history["items"].([]any) {
		entry := item.(map[string]any)
		decided[entry["kind"].(string)+":"+entry["purpose"].(string)] = entry
	}
	for _, key := range []string{"access:approve", "access:deny"} {
		if decided[key]["decided_by"] != principal || decided[key]["decided_by_name"] != name {
			t.Fatalf("%s history attribution: %v", key, decided[key])
		}
	}
	if decided["access:legacy"]["decided_by"] != "operator@example.test" || decided["access:legacy"]["decided_by_name"] != nil {
		t.Fatalf("legacy history attribution changed: %v", decided["access:legacy"])
	}

	audit, err := db.AuditHistory(ctx, store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "actor_type", Values: []string{"human"}}}})
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]bool{}
	for _, item := range audit.Items {
		var metadata map[string]any
		if err := json.Unmarshal(item["metadata"].(json.RawMessage), &metadata); err != nil {
			t.Fatal(err)
		}
		switch item["actor_id"] {
		case principal:
			if metadata["actor_name"] != name {
				t.Fatalf("%s audit name: %v", item["event_type"], metadata)
			}
			events[item["event_type"].(string)] = true
		case "operator@example.test":
			if _, ok := metadata["actor_name"]; ok {
				t.Fatalf("legacy audit row gained a name: %v", metadata)
			}
			events["legacy:"+item["event_type"].(string)] = true
		default:
			t.Fatalf("unexpected human actor: %v", item)
		}
	}
	for _, want := range []string{"request.approved", "request.denied", "grant.release_denied", "grant.revoked", "legacy:request.denied"} {
		if !events[want] {
			t.Fatalf("audit missing %s: %v", want, events)
		}
	}
	// Audit filters by the stable principal, never the display name.
	byName, err := db.AuditHistory(ctx, store.HistoryQuery{Limit: 100, Clauses: []store.HistoryClause{{Field: "actor", Values: []string{name}}}})
	if err != nil || len(byName.Items) != 0 {
		t.Fatalf("display name matched as an actor: %v %v", byName.Items, err)
	}
}

func TestOperatorBoundaryLeavesMachineSurfacesUnchanged(t *testing.T) {
	server := newBrowserServer(t, &config.Config{Browser: testBrowser()})
	for _, handler := range []http.Handler{server.PublicHandler(), server.ServiceHandler()} {
		for _, path := range []string{"/operator/api/snapshot", "/operator/"} {
			request := httptest.NewRequest(http.MethodGet, testOperatorOrigin+path, nil)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code == http.StatusOK {
				t.Fatalf("%s reachable without identity", path)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s response cacheable", path)
			}
		}
	}
	// The service listener has no browser surface at all, even for a verified
	// human, and its machine routes never read browser identity.
	request := httptest.NewRequest(http.MethodGet, testOperatorOrigin+"/operator/api/snapshot", nil)
	asOperator(request, "operator", "session-1")
	response := httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(response, request)
	if response.Code != http.StatusNotFound {
		t.Fatalf("service listener served the operator API: %d", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, testOperatorOrigin+"/v1/grant-requests", strings.NewReader("{}"))
	asOperator(request, "operator", "session-1")
	response = httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "service_token_invalid") {
		t.Fatalf("browser identity reached a service route: %d %s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodPost, testOperatorOrigin+config.ValidationCallbackPath, strings.NewReader("{}"))
	asOperator(request, "operator", "session-1")
	response = httptest.NewRecorder()
	server.ServiceHandler().ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("browser identity reached the management callback: %d %s", response.Code, response.Body.String())
	}
	// The root redirect carries no identity requirement and grants nothing.
	response = httptest.NewRecorder()
	server.PublicHandler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, testOperatorOrigin+"/", nil))
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/operator/" {
		t.Fatalf("root redirect: %d", response.Code)
	}
}
