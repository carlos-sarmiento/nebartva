package nebartvaresource_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	nr "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const (
	testServiceToken    = "synthetic-service-token-000000000000000"
	testValidationToken = "synthetic-validation-token-0000000000000"
	principalJSON       = `{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":"synthetic-session-fingerprint"}`
	allowJSON           = `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g-1","scope":"session","expires_at":1788103600,"retry":false,"principal":` + principalJSON + `}`
	authenticatedJSON   = `{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":"agent-a","expires_at":1788100030,"retry":false,"principal":` + principalJSON + `}`
	denyJSON            = `{"version":"nebartva.request-authorization.v1","allowed":false,"expires_at":null,"reason":"no_matching_grant","retry":false}`
	toolCall            = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart","arguments":{"container":"web"}}}`
)

func testConfig(t *testing.T) *nr.Config {
	t.Helper()
	return configFor(t)
}

func testAuthorizer(t *testing.T, body string) (*nr.Authorizer, *fakeAuthority) {
	return authorizer(t, testConfig(t), &authorityResponse{Status: 200, Body: json.RawMessage(body)}, 1788100000)
}

func protectedRequest(method, target, body string) *http.Request {
	request := httptest.NewRequest(method, target, strings.NewReader(body))
	request.Header.Set("Nebartva-Request", "synthetic.request.attestation")
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	return request
}

func sentBody(t *testing.T, fake *fakeAuthority) map[string]any {
	t.Helper()
	if len(fake.sent) != 1 {
		t.Fatalf("%d authority calls", len(fake.sent))
	}
	var body map[string]any
	if err := json.Unmarshal(fake.sent[0].body, &body); err != nil {
		t.Fatal(err)
	}
	return body
}

func TestMiddlewareReplaysBodyAndExposesVerified(t *testing.T) {
	a, fake := testAuthorizer(t, allowJSON)
	var seenBody string
	var verified *nr.Verified
	handler := nr.Middleware(a, nr.MiddlewareOptions{
		Resolve: func(r *http.Request, call *nr.RPCCall) (nr.Route, error) {
			name, arguments, ok := call.ToolCall()
			if !ok || name != "restart" {
				return nr.Route{}, nr.NewError(http.StatusBadRequest, "tool_unknown")
			}
			var args struct{ Container string }
			if err := json.Unmarshal(arguments, &args); err != nil {
				return nr.Route{}, err
			}
			return nr.Route{Capability: &nr.Capability{Type: "example.restart", Payload: map[string]string{"container": args.Container}}, RequestChannel: true}, nil
		},
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		seenBody = string(data)
		verified, _ = nr.VerifiedFrom(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/mcp", toolCall))
	if recorder.Code != http.StatusNoContent || seenBody != toolCall {
		t.Fatalf("status %d body %q", recorder.Code, seenBody)
	}
	if verified == nil || verified.AgentID() != "agent-a" || verified.Authorization.GrantID != "g-1" || verified.Authorization.Capability.Type != "example.restart" {
		t.Fatalf("verified %+v", verified)
	}
	sent := sentBody(t, fake)
	capability := sent["capability"].(map[string]any)
	if capability["type"] != "example.restart" || sent["include_request_channel"] != true {
		t.Fatalf("sent %v", sent)
	}
}

func TestMiddlewareDiscoveryAuthenticates(t *testing.T) {
	a, fake := testAuthorizer(t, authenticatedJSON)
	handler := nr.Middleware(a, nr.MiddlewareOptions{Discovery: nr.DiscoveryOptions{ExtraMethods: []string{"prompts/list"}}})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, _ := nr.VerifiedFrom(r.Context())
		if verified.Kind != nr.KindAuthentication {
			t.Errorf("kind %v", verified.Kind)
		}
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"prompts/list"}`))
	if recorder.Code != http.StatusOK || !strings.HasSuffix(fake.sent[0].url, "/v1/request-authenticate") {
		t.Fatalf("status %d url %s", recorder.Code, fake.sent[0].url)
	}
}

func TestMiddlewareDenials(t *testing.T) {
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler reached") })
	for _, test := range []struct {
		name     string
		options  nr.MiddlewareOptions
		request  func() *http.Request
		answer   string
		status   int
		body     string
		contains string
	}{
		{"missing attestation", nr.MiddlewareOptions{}, func() *http.Request {
			r := protectedRequest(http.MethodPost, "/mcp", toolCall)
			r.Header.Del("Nebartva-Request")
			return r
		}, allowJSON, 401, `{"error":"attestation_required"}`, ""},
		{"other credentials refused", nr.MiddlewareOptions{RejectOtherCredentials: true}, func() *http.Request {
			r := protectedRequest(http.MethodPost, "/mcp", toolCall)
			r.Header.Set("Authorization", "Bearer x")
			return r
		}, allowJSON, 401, `{"error":"headers_invalid"}`, ""},
		{"body over limit", nr.MiddlewareOptions{MaxBodyBytes: 8}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, allowJSON, 413, `{"error":"request_too_large"}`, ""},
		{"body over limit without length", nr.MiddlewareOptions{MaxBodyBytes: 8}, func() *http.Request {
			r := protectedRequest(http.MethodPost, "/mcp", toolCall)
			r.ContentLength = -1
			return r
		}, allowJSON, 413, `{"error":"request_too_large"}`, ""},
		{"per-route limit", nr.MiddlewareOptions{BodyLimit: func(*http.Request) int64 { return 4 }}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, allowJSON, 413, `{"error":"request_too_large"}`, ""},
		{"unreadable body", nr.MiddlewareOptions{}, func() *http.Request {
			r := protectedRequest(http.MethodPost, "/mcp", "")
			r.Body = io.NopCloser(iotest.ErrReader(errors.New("client went away")))
			r.ContentLength = -1
			return r
		}, allowJSON, 400, `{"error":"request_incomplete"}`, ""},
		{"denial names the grant", nr.MiddlewareOptions{}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, denyJSON, 403,
			`{"error":"grant_required","service":"example","type":"example.access","payload":{"resource":"example"},"reason":"no_matching_grant"}`, ""},
		{"resolver error", nr.MiddlewareOptions{Resolve: func(*http.Request, *nr.RPCCall) (nr.Route, error) { return nr.Route{}, errors.New("boom") }}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, allowJSON, 500, `{"error":"internal_error"}`, ""},
		{"JSON-RPC renderer", nr.MiddlewareOptions{Render: nr.JSONRPCRenderer}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, denyJSON, 403,
			`{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"grant_required","data":{"error":"grant_required","service":"example","type":"example.access","payload":{"resource":"example"},"reason":"no_matching_grant"}}}`, ""},
		{"authority outage", nr.MiddlewareOptions{}, func() *http.Request { return protectedRequest(http.MethodPost, "/mcp", toolCall) }, `{"broken":`, 503, `{"error":"authority_unavailable"}`, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, _ := authorizer(t, testConfig(t), &authorityResponse{Status: 200, BodyText: &test.answer}, 1788100000)
			recorder := httptest.NewRecorder()
			nr.Middleware(a, test.options)(never).ServeHTTP(recorder, test.request())
			if recorder.Code != test.status {
				t.Fatalf("status %d, want %d: %s", recorder.Code, test.status, recorder.Body)
			}
			jsonEqual(t, recorder.Body.Bytes(), []byte(test.body))
			if recorder.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("denial is cacheable")
			}
		})
	}
}

func TestMiddlewareRejectsInvalidLimit(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a limit above 16 MiB was accepted")
		}
	}()
	a, _ := testAuthorizer(t, allowJSON)
	nr.Middleware(a, nr.MiddlewareOptions{MaxBodyBytes: nr.MaximumBodyBytes + 1})
}

// A real server: the observed target is the raw request target, never the
// decoded path, and the authority call goes over TLS with the service token.
func TestRealServerObservesRawTarget(t *testing.T) {
	var authorityCalls atomic.Int32
	var observed atomic.Value
	authority := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorityCalls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+testServiceToken || r.URL.Path != "/prefix/v1/request-authorize" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct {
			Observed nr.ObservedRequest `json:"observed_request"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		observed.Store(body.Observed)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g","scope":"agent","expires_at":null,"retry":false,"principal":`+principalJSON+`}`)
	}))
	defer authority.Close()
	config, err := nr.LoadConfig(map[string]any{"authority_url": authority.URL + "/prefix/", "service_id": "example", "service_token": testServiceToken, "validation_token": testValidationToken, "timeout": "2s"})
	if err != nil {
		t.Fatal(err)
	}
	a := nr.NewAuthorizer(config, nr.WithTransport(authority.Client().Transport))
	resource := httptest.NewServer(nr.Middleware(a, nr.MiddlewareOptions{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	})))
	defer resource.Close()
	request, _ := http.NewRequest(http.MethodGet, resource.URL+"/files/a%20b%2Fc.txt?q=caf%C3%A9&x=%2B", nil)
	request.Header.Set("Nebartva-Request", "synthetic.request.attestation")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, _ := io.ReadAll(response.Body)
	if response.StatusCode != 200 || string(data) != "/files/a b/c.txt" {
		t.Fatalf("status %d body %q", response.StatusCode, data)
	}
	got := observed.Load().(nr.ObservedRequest)
	if got.PathQuery != "/files/a%20b%2Fc.txt?q=caf%C3%A9&x=%2B" || got.Method != "GET" || got.BodySHA256 != nr.BodyDigest(nil) {
		t.Fatalf("observed %+v", got)
	}
}

func TestAuthorityRedirectAndTimeoutDeny(t *testing.T) {
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer slow.Close()
	for name, server := range map[string]*httptest.Server{"redirect": redirect, "timeout": slow} {
		t.Run(name, func(t *testing.T) {
			config, _ := nr.LoadConfig(map[string]any{"authority_url": server.URL, "service_id": "example", "service_token": testServiceToken, "validation_token": testValidationToken, "timeout": "200ms"})
			a := nr.NewAuthorizer(config, nr.WithTransport(server.Client().Transport))
			start := time.Now()
			_, err := a.Verify(context.Background(), nr.FactsFromRequest(protectedRequest(http.MethodPost, "/mcp", toolCall), []byte(toolCall)))
			assertError(t, err, &expectedError{Status: 503, Category: nr.CategoryAuthorityUnavailable})
			if time.Since(start) > 3*time.Second {
				t.Fatal("the timeout was not a total deadline")
			}
		})
	}
	// The default transport verifies TLS: a self-signed authority is refused.
	config, _ := nr.LoadConfig(map[string]any{"authority_url": redirect.URL, "service_id": "example", "service_token": testServiceToken, "validation_token": testValidationToken})
	_, err := nr.NewAuthorizer(config).Verify(context.Background(), nr.FactsFromRequest(protectedRequest(http.MethodPost, "/mcp", toolCall), []byte(toolCall)))
	assertError(t, err, &expectedError{Status: 503, Category: nr.CategoryAuthorityUnavailable})
}

func TestForcedModesAndAttestationOverride(t *testing.T) {
	facts := nr.FactsFromRequest(protectedRequest(http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`), []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	a, fake := testAuthorizer(t, allowJSON)
	if _, err := a.Authorize(context.Background(), facts, nr.WithAttestation("second.attestation.value")); err != nil {
		t.Fatal(err)
	}
	if sent := sentBody(t, fake); sent["request_attestation"] != "second.attestation.value" || sent["version"] != "nebartva.request-authorization.v1" {
		t.Fatalf("sent %v", sent)
	}
	a, fake = testAuthorizer(t, authenticatedJSON)
	write := nr.FactsFromRequest(protectedRequest(http.MethodPost, "/v1/write", `{"a":1}`), []byte(`{"a":1}`))
	if authentication, err := a.Authenticate(context.Background(), write); err != nil || authentication.ExpiresAt.Unix() != 1788100030 {
		t.Fatalf("%+v %v", authentication, err)
	}
	if !strings.HasSuffix(fake.sent[0].url, "/v1/request-authenticate") {
		t.Fatal(fake.sent[0].url)
	}
	// A GET stream on an MCP path is discovery only when opted in.
	stream := nr.FactsFromRequest(protectedRequest(http.MethodGet, "/mcp", ""), nil)
	a, fake = testAuthorizer(t, authenticatedJSON)
	if verified, err := a.Verify(context.Background(), stream, nr.WithDiscoveryOptions(nr.DiscoveryOptions{GetIsDiscovery: true})); err != nil || verified.Kind != nr.KindAuthentication {
		t.Fatalf("%+v %v", verified, err)
	}
	// A precomputed digest is never discovery, even an empty body's.
	stream.Body, stream.BodySHA256 = nil, nr.BodyDigest(nil)
	a, fake = testAuthorizer(t, authenticatedJSON)
	_, _ = a.Verify(context.Background(), stream, nr.WithDiscoveryOptions(nr.DiscoveryOptions{GetIsDiscovery: true}))
	if len(fake.sent) != 1 || !strings.HasSuffix(fake.sent[0].url, "/v1/request-authorize") {
		t.Fatalf("a digest was classified as discovery: %v", fake.sent)
	}
	// Body and digest together are a programming error, not a denial.
	stream.Body = []byte("x")
	if _, err := a.Verify(context.Background(), stream); err == nil {
		t.Fatal("body and digest accepted together")
	} else if _, ok := nr.AsError(err); ok {
		t.Fatalf("programming error reported as %v", err)
	}
}

func TestCoverageDetail(t *testing.T) {
	answer := `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g","scope":"session","expires_at":1788103600,"retry":false,"covered_by":"session","standing":true,"overridden":true,"principal":` + principalJSON + `}`
	facts := nr.FactsFromRequest(protectedRequest(http.MethodPost, "/mcp", toolCall), []byte(toolCall))
	a, _ := testAuthorizer(t, answer)
	authorization, err := a.Authorize(context.Background(), facts, nr.WithCoverage())
	if err != nil || authorization.Coverage == nil || !authorization.Coverage.Standing || authorization.Coverage.CoveredBy != "session" {
		t.Fatalf("%+v %v", authorization, err)
	}
	// Standing means expires_at is null; coverage does not change it.
	a, _ = testAuthorizer(t, answer)
	if _, err = a.Authorize(context.Background(), facts, nr.WithCoverage(), nr.WithPolicy(nr.DecisionPolicy{RefuseStanding: true})); err != nil {
		t.Fatalf("%v", err)
	}
	malformed := strings.Replace(answer, `"standing":true`, `"standing":"yes"`, 1)
	a, _ = testAuthorizer(t, malformed)
	_, err = a.Authorize(context.Background(), facts, nr.WithCoverage())
	assertError(t, err, &expectedError{Status: 503, Category: nr.CategoryAuthorityUnavailable})
}

func TestGrantStatusRead(t *testing.T) {
	for _, test := range []struct {
		name   string
		status int
		body   string
		check  func(*nr.GrantStatus, error) bool
	}{
		{"active", 200, `{"grant_id":"g/1","active":true,"expires_at":1788103600,"revoked_at":null}`, func(s *nr.GrantStatus, err error) bool {
			return err == nil && s.Active && s.ExpiresAt.Unix() == 1788103600 && s.RevokedAt == nil
		}},
		{"revoked", 200, `{"grant_id":"g/1","active":false,"expires_at":null,"revoked_at":1788100000}`, func(s *nr.GrantStatus, err error) bool {
			return err == nil && !s.Active && s.RevokedAt.Unix() == 1788100000
		}},
		{"not found", 404, `{"error":{"code":"grant_not_found"}}`, func(_ *nr.GrantStatus, err error) bool {
			return errors.Is(err, nr.ErrGrantNotFound) && isCategory(err, nr.CategoryGrantNotFound)
		}},
		{"other grant", 200, `{"grant_id":"g-2","active":true,"expires_at":null,"revoked_at":null}`, func(_ *nr.GrantStatus, err error) bool { return isCategory(err, nr.CategoryAuthorityUnavailable) }},
		{"missing member", 200, `{"grant_id":"g/1","active":true,"expires_at":null}`, func(_ *nr.GrantStatus, err error) bool { return isCategory(err, nr.CategoryAuthorityUnavailable) }},
		{"outage", 503, `{}`, func(_ *nr.GrantStatus, err error) bool { return isCategory(err, nr.CategoryAuthorityUnavailable) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			a, fake := authorizer(t, testConfig(t), &authorityResponse{Status: test.status, Body: json.RawMessage(test.body)}, 1788100000)
			status, err := a.GrantStatus(context.Background(), "g/1")
			if !test.check(status, err) {
				t.Fatalf("%+v %v", status, err)
			}
			if got := fake.sent[0]; got.method != http.MethodGet || got.url != "https://nebartva.example/v1/grants/g%2F1" || got.header.Get("Authorization") != "Bearer "+testServiceToken {
				t.Fatalf("sent %s %s", got.method, got.url)
			}
		})
	}
}

func isCategory(err error, category string) bool {
	resourceError, ok := nr.AsError(err)
	return ok && resourceError.Category == category
}

func validationBody(requested string) string {
	return `{"agent_id":"agent-a","session_fingerprint":"f","type":"example.access","payload":{"resource":"example"},"requested":` + requested + `}`
}

func TestValidationHandlerOrder(t *testing.T) {
	config := testConfig(t)
	bearer := [][]string{{"Authorization", "Bearer " + testValidationToken}}
	policyCalls := 0
	counting := func(result nr.ValidationResult, err error) nr.ValidationPolicy {
		return func(context.Context, nr.ValidationRequest) (nr.ValidationResult, error) {
			policyCalls++
			return result, err
		}
	}
	standing := mustPolicy(nr.StandingAccessPolicy("example", "", "Use the example service."))
	for _, test := range []struct {
		name   string
		method string
		header [][]string
		body   string
		policy nr.ValidationPolicy
		status int
		answer string
	}{
		{"method", http.MethodGet, bearer, "", standing, 405, `{"error":"method_not_allowed"}`},
		{"credential before body", http.MethodPost, nil, strings.Repeat("x", 70000), standing, 401, `{"error":"callback_unauthorized"}`},
		{"too large", http.MethodPost, bearer, strings.Repeat(" ", 64*1024+1), standing, 413, `{"error":"request_too_large"}`},
		{"malformed", http.MethodPost, bearer, `{"agent_id":"agent-a"}`, counting(nr.Reject(""), nil), 200, `{"valid":false,"rejection_code":"request_invalid"}`},
		{"duplicate member", http.MethodPost, bearer, `{"agent_id":"agent-a","agent_id":"vega","session_fingerprint":"f","type":"t","payload":{},"requested":{"scope":"agent","standing":true}}`, counting(nr.Reject(""), nil), 200, `{"valid":false,"rejection_code":"request_invalid"}`},
		{"policy failure", http.MethodPost, bearer, validationBody(`{"scope":"agent","standing":true}`), counting(nr.ValidationResult{}, errors.New("ports unavailable")), 503, `{"error":"validation_unavailable"}`},
		{"builder refuses", http.MethodPost, bearer, validationBody(`{"scope":"agent","standing":true}`), counting(nr.Reject("not_allowed"), nil), 500, `{"error":"validation_response_invalid"}`},
		{"scope unsupported", http.MethodPost, bearer, validationBody(`{"scope":"session","standing":false,"ttl_seconds":60}`), standing, 200, `{"valid":false,"rejection_code":"scope_unsupported"}`},
		{"finite standing-only", http.MethodPost, bearer, validationBody(`{"scope":"agent","standing":false,"ttl_seconds":60}`), standing, 200, `{"valid":false,"rejection_code":"request_invalid"}`},
		{"other type", http.MethodPost, bearer, strings.Replace(validationBody(`{"scope":"agent","standing":true}`), "example.access", "example.admin", 1), standing, 200, `{"valid":false,"rejection_code":"capability_invalid"}`},
		{"titled", http.MethodPost, bearer, validationBody(`{"scope":"agent","standing":true}`), mustPolicy(nr.StandingAccessPolicy("example", "Example", "s")), 200,
			`{"valid":true,"canonical_type":"example.access","canonical_payload":{"resource":"example"},"requested_option":{"scope":"agent","standing":true},"approval_options":[],"display":{"title":"Example","summary":"s"}}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			policyCalls = 0
			request := httptest.NewRequest(test.method, nr.ValidationPath, strings.NewReader(test.body))
			request.Header = headerOf(test.header)
			recorder := httptest.NewRecorder()
			nr.ValidationHandler(config, test.policy).ServeHTTP(recorder, request)
			if recorder.Code != test.status {
				t.Fatalf("status %d, want %d: %s", recorder.Code, test.status, recorder.Body)
			}
			jsonEqual(t, recorder.Body.Bytes(), []byte(test.answer))
			if test.name == "malformed" && policyCalls != 0 {
				t.Fatal("policy ran for a malformed request")
			}
		})
	}
}

func TestGrantTablePolicy(t *testing.T) {
	var lookups []string
	policy := mustPolicy(nr.GrantTablePolicy(map[string]nr.GrantPolicy{
		"axle.port": {
			Canonicalize: func(_ context.Context, request nr.ValidationRequest) (any, *nr.Rejection, error) {
				var payload struct {
					Port string `json:"port"`
				}
				if json.Unmarshal(request.Payload, &payload) != nil || payload.Port == "" {
					return nil, &nr.Rejection{Code: nr.RejectRequestInvalid}, nil
				}
				lookups = append(lookups, payload.Port)
				if payload.Port != "usb-1" {
					return nil, &nr.Rejection{Code: nr.RejectCapabilityInvalid}, nil
				}
				return map[string]string{"port": payload.Port}, nil, nil
			},
			Describe: func(_ nr.ValidationRequest, canonical any) nr.Display {
				return nr.Display{Title: "Use " + canonical.(map[string]string)["port"], Summary: "Attach the port."}
			},
			Scopes:        []string{nr.ScopeSession},
			MaxTTLSeconds: 3600,
			ApprovalOptions: []nr.ApprovalOption{
				{Label: "15 minutes", GrantOption: nr.FiniteOption(nr.ScopeSession, 900)},
				{Label: "1 hour", GrantOption: nr.FiniteOption(nr.ScopeSession, 3600)},
			},
			AdditionalData: func(nr.ValidationRequest, any) any { return map[string]int{"live_ports": 1} },
		},
	}))
	request := func(payload string, option nr.GrantOption) nr.ValidationRequest {
		return nr.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "f", Type: "axle.port", Payload: json.RawMessage(payload), Requested: option}
	}
	cases := []struct {
		name    string
		request nr.ValidationRequest
		answer  string
	}{
		{"accepted with deduplicated presets", request(`{"port":"usb-1"}`, nr.FiniteOption(nr.ScopeSession, 3600)),
			`{"valid":true,"canonical_type":"axle.port","canonical_payload":{"port":"usb-1"},"additional_data":{"live_ports":1},"requested_option":{"scope":"session","standing":false,"ttl_seconds":3600},"approval_options":[{"label":"15 minutes","scope":"session","standing":false,"ttl_seconds":900}],"display":{"title":"Use usb-1","summary":"Attach the port."}}`},
		{"unknown type", nr.ValidationRequest{Type: "axle.other", Requested: nr.StandingOption()}, `{"valid":false,"rejection_code":"capability_invalid"}`},
		{"live lookup refuses", request(`{"port":"usb-9"}`, nr.FiniteOption(nr.ScopeSession, 60)), `{"valid":false,"rejection_code":"capability_invalid"}`},
		{"malformed payload", request(`{}`, nr.FiniteOption(nr.ScopeSession, 60)), `{"valid":false,"rejection_code":"request_invalid"}`},
		{"agent scope", request(`{"port":"usb-1"}`, nr.FiniteOption(nr.ScopeAgent, 60)), `{"valid":false,"rejection_code":"scope_unsupported"}`},
		{"ttl over cap", request(`{"port":"usb-1"}`, nr.FiniteOption(nr.ScopeSession, 7200)), `{"valid":false,"rejection_code":"ttl_out_of_range","max_ttl_seconds":3600}`},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			result, err := policy(context.Background(), test.request)
			if err != nil {
				t.Fatal(err)
			}
			answer, err := nr.BuildValidationResponse(test.request.Requested, result)
			if err != nil {
				t.Fatal(err)
			}
			jsonEqual(t, answer, []byte(test.answer))
		})
	}
	standingForbidden := mustPolicy(nr.GrantTablePolicy(map[string]nr.GrantPolicy{"x.y": {Payload: map[string]any{}, Title: "t", Summary: "s", MaxTTLSeconds: 60}}))
	for name, table := range map[string]map[string]nr.GrantPolicy{
		"duplicate presets": {"x.y": {Payload: map[string]any{}, Title: "t", Summary: "s", MaxTTLSeconds: 900, ApprovalOptions: []nr.ApprovalOption{{Label: "a", GrantOption: nr.FiniteOption(nr.ScopeSession, 900)}, {Label: "b", GrantOption: nr.FiniteOption(nr.ScopeSession, 900)}}}},
		"preset over cap":   {"x.y": {Payload: map[string]any{}, Title: "t", Summary: "s", MaxTTLSeconds: 900, ApprovalOptions: []nr.ApprovalOption{{Label: "a", GrantOption: nr.FiniteOption(nr.ScopeSession, 901)}}}},
		"min over max":      {"x.y": {Payload: map[string]any{}, Title: "t", Summary: "s", MaxTTLSeconds: 900, MinTTLSeconds: 901}},
		"accepts nothing":   {"x.y": {Payload: map[string]any{}, Title: "t", Summary: "s"}},
	} {
		if _, err := nr.GrantTablePolicy(table); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	result, _ := standingForbidden(context.Background(), nr.ValidationRequest{Type: "x.y", Payload: json.RawMessage(`{}`), Requested: nr.StandingOption()})
	if result.Reject == nil || result.Reject.Code != nr.RejectStandingUnsupported {
		t.Fatalf("%+v", result)
	}
}

func mustPolicy(policy nr.ValidationPolicy, err error) nr.ValidationPolicy {
	if err != nil {
		panic(err)
	}
	return policy
}

func TestRevocationHandler(t *testing.T) {
	config := testConfig(t)
	failing := nr.RevocationHandler(config, func(context.Context, nr.RevocationNotice) error { return errors.New("store down") })
	recorder := postCallback(t, failing, [][]string{{"Authorization", "Bearer " + testValidationToken}}, []byte(`{"grant_id":"g"}`))
	if recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("hook failure answered %d", recorder.Code)
	}
	recorder = postCallback(t, nr.RevocationHandler(config, nil), [][]string{{"Authorization", "Bearer " + testValidationToken}}, []byte(`{"grant_id":"g"}`))
	if recorder.Code != http.StatusNoContent || recorder.Body.Len() != 0 {
		t.Fatalf("no-hook acknowledgement %d %q", recorder.Code, recorder.Body)
	}
	request := httptest.NewRequest(http.MethodPut, nr.RevocationPath, nil)
	recorder = httptest.NewRecorder()
	nr.RevocationHandler(config, nil).ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT answered %d", recorder.Code)
	}
	mux := http.NewServeMux()
	nr.RegisterCallbacks(mux, config, mustPolicy(nr.StandingAccessPolicy("example", "", "s")), nil)
	for _, path := range []string{nr.ValidationPath, nr.RevocationPath} {
		request := httptest.NewRequest(http.MethodPost, path, nil)
		recorder = httptest.NewRecorder()
		mux.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated answered %d", path, recorder.Code)
		}
	}
}

func TestDigestReader(t *testing.T) {
	body := []byte("streamed upload body")
	reader := nr.NewDigestReader(bytes.NewReader(body), nr.BodyDigest(body))
	data, err := io.ReadAll(reader)
	if err != nil || !bytes.Equal(data, body) || !reader.Verified() {
		t.Fatalf("%q %v", data, err)
	}
	tampered := nr.NewDigestReader(bytes.NewReader([]byte("other bytes")), nr.BodyDigest(body))
	if _, err := io.ReadAll(tampered); !errors.Is(err, nr.ErrDigestMismatch) || !isCategory(err, nr.CategoryBodyDigestMismatch) || tampered.Verified() {
		t.Fatalf("mismatch not detected: %v", err)
	} else if resourceError, _ := nr.AsError(err); resourceError.Status != http.StatusBadRequest {
		t.Fatalf("mismatch status %d", resourceError.Status)
	}
}

func TestSecretsAreRedacted(t *testing.T) {
	config := testConfig(t)
	encoded, _ := json.Marshal(config)
	for _, text := range []string{config.String(), fmt.Sprintf("%v %+v %#v %s", config, config, config, config), fmt.Sprintf("%v %#v", *config, config.ServiceToken), string(encoded)} {
		if strings.Contains(text, testServiceToken) || strings.Contains(text, testValidationToken) {
			t.Fatalf("secret leaked: %s", text)
		}
	}
	a, _ := testAuthorizer(t, denyJSON)
	_, err := a.Verify(context.Background(), nr.FactsFromRequest(protectedRequest(http.MethodPost, "/mcp", toolCall), []byte(toolCall)))
	if text := fmt.Sprintf("%v %+v", err, err); strings.Contains(text, "synthetic.request.attestation") || strings.Contains(text, testServiceToken) || strings.Contains(text, "restart") {
		t.Fatalf("error leaked request data: %s", text)
	}
}

func TestConfigDecodesFromYAMLAndJSON(t *testing.T) {
	block := map[string]any{"authority_url": "https://nebartva.example", "service_id": "example", "service_token": testServiceToken, "validation_token": testValidationToken, "timeout": "4s"}
	var fromYAML nr.Config
	// The callback a YAML library passes to UnmarshalYAML.
	err := fromYAML.UnmarshalYAML(func(target any) error {
		*(target.(*map[string]any)) = block
		return nil
	})
	if err != nil || fromYAML.Timeout != 4*time.Second || fromYAML.ServiceToken.Value() != testServiceToken {
		t.Fatalf("%v %v", fromYAML, err)
	}
	var wrapper struct {
		Nebartva nr.Config `json:"nebartva"`
	}
	data, _ := json.Marshal(map[string]any{"nebartva": block})
	if err := json.Unmarshal(data, &wrapper); err != nil || wrapper.Nebartva.ServiceID != "example" {
		t.Fatalf("%v %v", wrapper.Nebartva, err)
	}
	block["timeout_seconds"] = 5
	data, _ = json.Marshal(map[string]any{"nebartva": block})
	if err := json.Unmarshal(data, &wrapper); !isCategory(err, nr.CategoryConfigInvalid) {
		t.Fatalf("retired key accepted: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"nebartva":{"service_id":"a","service_id":"b"}}`), &wrapper); !isCategory(err, nr.CategoryConfigInvalid) {
		t.Fatalf("duplicate key accepted: %v", err)
	}
}

func TestDefaultTokenFileReader(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "service")
	os.WriteFile(good, []byte(testServiceToken+"\n"), 0o600)
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, nil, 0o600)
	load := func(path string) error {
		_, err := nr.LoadConfig(map[string]any{"authority_url": "https://nebartva.example", "service_id": "example", "service_token_file": path, "validation_token": testValidationToken})
		return err
	}
	if err := load(good); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{empty, dir, filepath.Join(dir, "absent")} {
		if err := load(path); !isCategory(err, nr.CategoryConfigInvalid) {
			t.Fatalf("%s accepted: %v", path, err)
		}
	}
}

func TestRPCCallToolCall(t *testing.T) {
	call := nr.ParseRPCCall([]byte(toolCall))
	name, arguments, ok := call.ToolCall()
	if !ok || name != "restart" || string(arguments) != `{"container":"web"}` || string(call.ID) != "7" {
		t.Fatalf("%q %s %v", name, arguments, ok)
	}
	for _, body := range []string{`[` + toolCall + `]`, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":1}}`, `{"jsonrpc":"2.0","method":"tools/list"}`} {
		if _, _, ok := nr.ParseRPCCall([]byte(body)).ToolCall(); ok {
			t.Fatalf("%s parsed as a tool call", body)
		}
	}
}

func TestLocalBindingValidation(t *testing.T) {
	base := nr.FactsFromRequest(protectedRequest(http.MethodPost, "/v1/x", `{}`), []byte(`{}`))
	for name, mutate := range map[string]func(*nr.RequestFacts){
		"lowercase method":  func(f *nr.RequestFacts) { f.Method = "post" },
		"absolute target":   func(f *nr.RequestFacts) { f.Target = "https://example/x" },
		"fragment":          func(f *nr.RequestFacts) { f.Target = "/x#y" },
		"bad escape":        func(f *nr.RequestFacts) { f.Target = "/x%zz" },
		"truncated escape":  func(f *nr.RequestFacts) { f.Target = "/x%2" },
		"non-ASCII target":  func(f *nr.RequestFacts) { f.Target = "/caf\u00e9" },
		"long target":       func(f *nr.RequestFacts) { f.Target = "/" + strings.Repeat("a", 4096) },
		"long content type": func(f *nr.RequestFacts) { f.Header.Set("Content-Type", strings.Repeat("a", 513)) },
		"long idempotency":  func(f *nr.RequestFacts) { f.Header.Set("Idempotency-Key", strings.Repeat("k", 257)) },
		"malformed digest":  func(f *nr.RequestFacts) { f.Body, f.BodySHA256 = nil, "abc" },
		"padded digest":     func(f *nr.RequestFacts) { f.Body, f.BodySHA256 = nil, nr.BodyDigest(nil)+"=" },
	} {
		t.Run(name, func(t *testing.T) {
			facts := base
			facts.Header = base.Header.Clone()
			mutate(&facts)
			a, fake := testAuthorizer(t, allowJSON)
			_, err := a.Verify(context.Background(), facts)
			assertError(t, err, &expectedError{Status: 400, Category: nr.CategoryRequestInvalid})
			if len(fake.sent) != 0 {
				t.Fatal("the authority was called")
			}
		})
	}
	facts := base
	facts.Header = base.Header.Clone()
	facts.Header.Set("Nebartva-Request", strings.Repeat("a", nr.MaximumAttestationBytes+1))
	a, _ := testAuthorizer(t, allowJSON)
	_, err := a.Verify(context.Background(), facts)
	assertError(t, err, &expectedError{Status: 401, Category: nr.CategoryHeadersInvalid})
	facts.Header.Set("Nebartva-Request", strings.Repeat("a", 32*1024))
	if _, err := a.Verify(context.Background(), facts); err != nil {
		t.Fatalf("a 32 KiB attestation was refused: %v", err)
	}
}
