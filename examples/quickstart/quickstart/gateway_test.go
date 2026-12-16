package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestGatewayInjectsOperatorOnlyOnBrowserHost checks the one security
// property of the dev gateway: client X-Auth-* headers never pass, and the
// fixed operator identity is added only for /operator/ on the browser host.
func TestGatewayInjectsOperatorOnlyOnBrowserHost(t *testing.T) {
	for _, item := range []struct {
		host, path string
		operator   bool
	}{
		{"localhost:8443", "/operator/api/snapshot", true},
		{"nebartva.quickstart.test:8443", "/operator/api/snapshot", false},
		{"nebartva.quickstart.test:8443", "/mcp", false},
		{"canary.quickstart.test:8443", "/mcp", false},
	} {
		var seen http.Header
		upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }))
		handler := routeAll(upstream.URL)
		request := httptest.NewRequest(http.MethodGet, "https://"+item.host+item.path, nil)
		request.Header.Set("X-Auth-Kind", "human")
		request.Header.Set("X-Auth-Subject", "spoofed")
		request.Header.Set("x-auth-groups", "spoofed")
		handler.ServeHTTP(httptest.NewRecorder(), request)
		upstream.Close()
		if seen == nil {
			t.Fatalf("%s%s not routed", item.host, item.path)
		}
		subject := seen.Get("X-Auth-Subject")
		if item.operator && (subject != operatorSub || seen.Get("X-Auth-Groups") != operatorGrp) {
			t.Fatalf("%s%s: operator not injected: %q", item.host, item.path, subject)
		}
		if !item.operator && (subject != "" || seen.Get("X-Auth-Kind") != "" || seen.Get("X-Auth-Groups") != "") {
			t.Fatalf("%s%s: identity headers passed: %v", item.host, item.path, seen)
		}
	}
}
