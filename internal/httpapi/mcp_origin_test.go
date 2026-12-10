package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

// postMCP sends one MCP request through the public handler with an arbitrary
// Host and zero or more Origin headers.
func (m *attestedMCP) postMCP(path, body, token, host string, origins ...string) *httptest.ResponseRecorder {
	m.t.Helper()
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	if token != "" {
		request.Header.Set(requestattestation.RequestHeader, token)
	}
	request.Host = host
	for _, origin := range origins {
		request.Header.Add("Origin", origin)
	}
	recorder := httptest.NewRecorder()
	m.server.PublicHandler().ServeHTTP(recorder, request)
	return recorder
}

// The Host header is never a trust boundary, so every MCP request is judged on
// its credentials and, for a browser, its Origin. A request with no Origin is
// an ordinary non-browser MCP client and goes straight to authentication.
func TestMCPIgnoresHostAndEnforcesPublicOrigin(t *testing.T) {
	m := newAttestedMCP(t)
	m.server.config.Server.PublicOrigin = testOperatorOrigin
	// A non-browser client, on any Host at all, reaches the MCP application.
	for _, host := range []string{"", "nebartva.example.test", "nebartva-internal.example.test", "other.example.test", testOperatorHost + ":8443", "192.0.2.2", "Nebartva.Example.Test"} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		request.Host = host
		recorder := httptest.NewRecorder()
		m.server.PublicHandler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"serverInfo"`) {
			t.Fatalf("Host %q rejected on the MCP endpoint: %d %s", host, recorder.Code, recorder.Body.String())
		}
	}
	// A browser Origin must be exactly the configured public origin.
	for _, tc := range []struct {
		name    string
		origins []string
	}{
		{"foreign origin", []string{"https://evil.example.test"}},
		{"sibling origin", []string{"https://other.example.test"}},
		{"http origin", []string{"http://" + testOperatorHost}},
		{"origin with path", []string{testOperatorOrigin + "/"}},
		{"null origin", []string{"null"}},
		{"empty origin", []string{""}},
		{"duplicate origin", []string{testOperatorOrigin, testOperatorOrigin}},
		{"one good one bad", []string{testOperatorOrigin, "https://evil.example.test"}},
	} {
		request := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize"}`))
		request.Host = "nebartva-internal.example.test"
		for _, origin := range tc.origins {
			request.Header.Add("Origin", origin)
		}
		recorder := httptest.NewRecorder()
		m.server.PublicHandler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"origin_not_allowed"`) {
			t.Fatalf("%s: %d %s", tc.name, recorder.Code, recorder.Body.String())
		}
	}
	// The Origin is checked before the MCP application runs, so a refused
	// browser never reaches MCP authentication: the unsigned request below
	// yields 403 origin_not_allowed and not an attestation error.
	if recorder := m.postMCP("/mcp/manage", managementCall("list_services", map[string]any{}), "", "nebartva-internal.example.test", "https://evil.example.test"); recorder.Code != http.StatusForbidden || strings.Contains(recorder.Body.String(), "request_attestation_invalid") {
		t.Fatalf("origin check ran after dispatch: %d %s", recorder.Code, recorder.Body.String())
	}
}

// Startup validation and this guard share one rule: public_origin must be
// the exact Origin a browser emits (lowercase host, no default port), with at
// most one trailing "/". So every public_origin that passes validation admits
// its browser, and every other spelling of the same origin is refused at
// startup rather than silently refusing browsers here. The incoming header is
// never normalised: spellings a browser never sends stay refused.
func TestMCPOriginAgreesWithStartupValidation(t *testing.T) {
	initialize := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
	for _, tc := range []struct{ configured, browser string }{
		{"https://nebartva.example.test", "https://nebartva.example.test"},
		{"https://nebartva.example.test/", "https://nebartva.example.test"},
		{"https://nebartva.example.test:8443/", "https://nebartva.example.test:8443"},
		{"https://127.0.0.1:8443", "https://127.0.0.1:8443"},
		{"https://[2001:db8::1]/", "https://[2001:db8::1]"},
		{"https://[::ffff:7f00:1]", "https://[::ffff:7f00:1]"},
		{"https://nebartva.example.test.", "https://nebartva.example.test."},
	} {
		m := newAttestedMCP(t)
		m.server.config.Server.PublicOrigin = tc.configured
		if err := m.server.config.Validate(); err != nil && strings.Contains(err.Error(), "public_origin") {
			t.Fatalf("configured %q fails validation: %v", tc.configured, err)
		}
		if recorder := m.postMCP("/mcp", initialize, "", "nebartva-internal.example.test", tc.browser); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"serverInfo"`) {
			t.Fatalf("configured %q: browser Origin %q refused: %d %s", tc.configured, tc.browser, recorder.Code, recorder.Body.String())
		}
		for _, origins := range [][]string{{tc.browser + "/"}, {strings.ToUpper(tc.browser[:9]) + tc.browser[9:]}, {tc.browser, tc.browser}, {"null"}, {"https://evil.example.test"}} {
			if recorder := m.postMCP("/mcp", initialize, "", "nebartva-internal.example.test", origins...); recorder.Code != http.StatusForbidden || !strings.Contains(recorder.Body.String(), `"origin_not_allowed"`) {
				t.Fatalf("configured %q, origins %q: %d %s", tc.configured, origins, recorder.Code, recorder.Body.String())
			}
		}
	}
	// Other spellings of the same origin never get past startup, so there is
	// no deployment in which validation passes and the guard refuses the
	// browser the configuration names.
	// The absolute DNS name and the relative one are different origins, and
	// each only admits its own exact Origin header.
	for _, tc := range []struct{ configured, other string }{
		{"https://nebartva.example.test", "https://nebartva.example.test."},
		{"https://nebartva.example.test.", "https://nebartva.example.test"},
		{"https://[::ffff:7f00:1]", "https://[::ffff:127.0.0.1]"},
		{"https://127.0.0.1", "https://127.1"},
	} {
		m := newAttestedMCP(t)
		m.server.config.Server.PublicOrigin = tc.configured
		if recorder := m.postMCP("/mcp", initialize, "", "nebartva-internal.example.test", tc.other); recorder.Code != http.StatusForbidden {
			t.Fatalf("configured %q served Origin %q: %d %s", tc.configured, tc.other, recorder.Code, recorder.Body.String())
		}
	}
	for _, configured := range []string{"https://nebartva.example.test:443", "https://Nebartva.Example.TEST/", "https://NEBARTVA.example.test:443/", "https://[2001:DB8::1]", "https://127.1", "https://[::ffff:127.0.0.1]", "https://Nebartva.Example.Test."} {
		m := newAttestedMCP(t)
		m.server.config.Server.PublicOrigin = configured
		if err := m.server.config.Validate(); err == nil || !strings.Contains(err.Error(), "written as a browser sends it") {
			t.Fatalf("configured %q passed validation: %v", configured, err)
		}
	}
}

// The required pair: a credentialed MCP request on an alias Host succeeds, and
// the same request carrying a disallowed Origin is refused with 403.
func TestCredentialedMCPSucceedsOnAliasHostAndRejectsForeignOrigin(t *testing.T) {
	m := newManagementMCP(t)
	m.server.config.Server.PublicOrigin = testOperatorOrigin
	m.managementGrant(authority.ManagementServicesRead)
	body := managementCall("list_services", map[string]any{})

	// Credential plus alias Host, no Origin: the ordinary agent path, served.
	if recorder := m.postMCP("/mcp/manage", body, m.managementToken(body), "nebartva-internal.example.test"); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "items") {
		t.Fatalf("alias host: %d %s", recorder.Code, recorder.Body.String())
	}
	// The same credentialed request on a completely unrelated Host still works.
	if recorder := m.postMCP("/mcp/manage", body, m.managementToken(body), "other.example.test"); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "items") {
		t.Fatalf("unrelated host: %d %s", recorder.Code, recorder.Body.String())
	}
	// A credentialed browser request from Nebartva's own origin is served.
	if recorder := m.postMCP("/mcp/manage", body, m.managementToken(body), "nebartva-internal.example.test", testOperatorOrigin); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "items") {
		t.Fatalf("public origin: %d %s", recorder.Code, recorder.Body.String())
	}
	// The same request with a disallowed Origin is refused before dispatch.
	// Keep its signed token: the retry below presents exactly this token.
	refusedToken := m.managementToken(body)
	recorder := m.postMCP("/mcp/manage", body, refusedToken, "nebartva-internal.example.test", "https://evil.example.test")
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("disallowed origin status: %d %s", recorder.Code, recorder.Body.String())
	}
	var refusal struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &refusal); err != nil || refusal.Error.Code != "origin_not_allowed" {
		t.Fatalf("disallowed origin body: %s %v", recorder.Body.String(), err)
	}
	// The refused request never consumed its single-use attestation: sending
	// the very same token again without the hostile Origin still authorizes,
	// which proves the guard rejected it ahead of any MCP processing.
	if recorder := m.postMCP("/mcp/manage", body, refusedToken, "nebartva.example.test"); recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "items") {
		t.Fatalf("replay after refused origin: %d %s", recorder.Code, recorder.Body.String())
	}
}

// A signed request to the bare /mcp path must be answered by the protected
// handler as the very first response. A redirect would be worse than useless
// here: the attestation binds method and path, so the client would have to
// sign a second one. Nothing in the routing consults Host, so the same signed
// request is served directly on every Host, including an alias.
func TestSignedMCPOnBarePathIsServedDirectly(t *testing.T) {
	m := newAttestedMCP(t)
	m.server.config.Server.PublicOrigin = testOperatorOrigin
	body := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grant_status","arguments":{}}}`
	for _, host := range []string{"nebartva-internal.example.test", "other.example.test", testOperatorHost + ":8443", "192.0.2.2"} {
		token := m.attest(requestattestation.AuthorityServiceID, m.local(nil), nebartvamint.NewBinding("POST", "/mcp", "application/json", "", []byte(body)))
		recorder := m.postMCP("/mcp", body, token, host)
		if recorder.Code != http.StatusOK {
			t.Fatalf("signed POST /mcp on Host %q: %d %s", host, recorder.Code, recorder.Body.String())
		}
		if location := recorder.Header().Get("Location"); location != "" {
			t.Fatalf("signed POST /mcp on Host %q was redirected to %q", host, location)
		}
		if !strings.Contains(recorder.Body.String(), "grants") || strings.Contains(recorder.Body.String(), "request_attestation_invalid") {
			t.Fatalf("signed POST /mcp on Host %q never reached the MCP handler: %d %s", host, recorder.Code, recorder.Body.String())
		}
	}
}
