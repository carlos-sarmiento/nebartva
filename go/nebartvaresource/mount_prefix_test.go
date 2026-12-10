package nebartvaresource_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	nr "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const serviceAllowJSON = `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"g-9","scope":"agent","expires_at":null,"retry":false,"principal":{"agent_id":"service.binder","runtime_id":"service","session_fingerprint":"synthetic-service-fingerprint"}}`

// The one strip rule, directly, including the wiring-mismatch cases.
func TestRoutingPathStripRule(t *testing.T) {
	cases := []struct{ path, prefix, want string }{
		{"/ops/mcp", "/ops", "/mcp"},
		{"/ops/mcp/", "/ops", "/mcp/"},
		{"/ops/mcp", "/ops/", "/mcp"},
		{"/ops", "/ops", "/"},
		{"/opsmcp", "/ops", "/opsmcp"},
		{"/mcp", "/ops", "/mcp"},
		{"/mcp", "/", "/mcp"},
		{"/mcp", "", "/mcp"},
		{"/ops/mcp", "ops", "/mcp"},
		{"/", "/", "/"},
	}
	for _, c := range cases {
		if got := nr.RoutingPath(c.path, c.prefix); got != c.want {
			t.Errorf("RoutingPath(%q, %q) = %q, want %q", c.path, c.prefix, got, c.want)
		}
	}
	facts := nr.RequestFacts{Method: http.MethodPost, Target: "/ops/mcp?a=1", Path: "/ops/mcp", MountPrefix: "/ops"}
	if got := facts.RoutingPath(); got != "/mcp" {
		t.Errorf("facts routing path %q", got)
	}
}

// A handler mounted under a prefix is the same MCP server as one at the root.
func TestMiddlewareMountedUnderAPrefixAuthenticatesDiscovery(t *testing.T) {
	a, fake := testAuthorizer(t, authenticatedJSON)
	handler := nr.Middleware(a, nr.MiddlewareOptions{MountPrefix: "/ops"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		verified, _ := nr.VerifiedFrom(r.Context())
		if verified.Kind != nr.KindAuthentication {
			t.Errorf("kind %v", verified.Kind)
		}
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/ops/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if recorder.Code != http.StatusOK || !strings.HasSuffix(fake.sent[0].url, "/v1/request-authenticate") {
		t.Fatalf("status %d url %s", recorder.Code, fake.sent[0].url)
	}
}

func TestMiddlewareMountedUnderAPrefixRefusesServiceIdentity(t *testing.T) {
	a, _ := testAuthorizer(t, serviceAllowJSON)
	never := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler reached") })
	handler := nr.Middleware(a, nr.MiddlewareOptions{MountPrefix: "/ops"})(never)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/ops/mcp", toolCall))
	if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), "service_identity_http_only") {
		t.Fatalf("status %d body %s", recorder.Code, recorder.Body.String())
	}
}

func TestMiddlewareMountedUnderAPrefixAttestsTheReceivedPath(t *testing.T) {
	a, fake := testAuthorizer(t, allowJSON)
	handler := nr.Middleware(a, nr.MiddlewareOptions{MountPrefix: "/ops"})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/ops/mcp?x=%2F", toolCall))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status %d", recorder.Code)
	}
	observed := sentBody(t, fake)["observed_request"].(map[string]any)
	if observed["path_query"] != "/ops/mcp?x=%2F" {
		t.Fatalf("path_query %v", observed["path_query"])
	}
}

// Without the option the mounted path is an ordinary HTTP path, which is what
// a root-mounted app or a handler behind http.StripPrefix gets.
func TestMiddlewareWithoutMountPrefixIgnoresTheMountedPath(t *testing.T) {
	a, _ := testAuthorizer(t, serviceAllowJSON)
	handler := nr.Middleware(a, nr.MiddlewareOptions{})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, protectedRequest(http.MethodPost, "/ops/mcp", toolCall))
	if recorder.Code != http.StatusNoContent {
		t.Fatalf("status %d body %s", recorder.Code, recorder.Body.String())
	}
}
