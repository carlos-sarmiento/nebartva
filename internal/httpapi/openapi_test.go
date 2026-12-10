package httpapi

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

func TestOpenAPIDocumentIsPublicOnThePublicListener(t *testing.T) {
	m := newAttestedMCP(t)
	public := m.server.PublicHandler()
	call := func(method, path string) *httptest.ResponseRecorder {
		out := httptest.NewRecorder()
		public.ServeHTTP(out, httptest.NewRequest(method, path, nil))
		return out
	}
	get := call(http.MethodGet, openAPIPath)
	if get.Code != http.StatusOK || get.Header().Get("Content-Type") != "application/json" || !bytes.Equal(get.Body.Bytes(), openAPIDocument) {
		t.Fatalf("GET: %d %q", get.Code, get.Header().Get("Content-Type"))
	}
	var doc struct {
		OpenAPI string `json:"openapi"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &doc); err != nil || !strings.HasPrefix(doc.OpenAPI, "3.") {
		t.Fatalf("openapi %q, err %v", doc.OpenAPI, err)
	}
	head := call(http.MethodHead, openAPIPath)
	if head.Code != http.StatusOK || head.Header().Get("Content-Type") != "application/json" || head.Body.Len() != 0 {
		t.Fatalf("HEAD: %d, %d body bytes", head.Code, head.Body.Len())
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		if out := call(method, openAPIPath); out.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: %d, want 405", method, out.Code)
		}
	}
	for _, path := range []string{openAPIPath + "/", "/.well-known/openapi.jsonx", "/.well-known/", "/openapi.json", "/operator/api/openapi.json", "/docs"} {
		if out := call(http.MethodGet, path); out.Code == http.StatusOK || strings.Contains(out.Body.String(), `"openapi"`) {
			t.Errorf("GET %s: %d served the document", path, out.Code)
		}
	}
	if out := call(http.MethodGet, "/operator/api/snapshot"); out.Code != http.StatusUnauthorized {
		t.Errorf("operator API without identity: %d, want 401", out.Code)
	}
	// The service listener does not serve it.
	out := httptest.NewRecorder()
	m.server.ServiceHandler().ServeHTTP(out, httptest.NewRequest(http.MethodGet, openAPIPath, nil))
	if out.Code == http.StatusOK {
		t.Error("the service listener serves the public document")
	}
}

// publicMounts maps the public listener's subtree patterns to the routes
// they serve that the operator API source does not list.
var publicMounts = map[string][]string{
	openAPIPath:      {"GET " + openAPIPath},
	"/operator/api/": {},
	"/operator/":     {"GET /operator/", "GET /operator/{path}"},
	"GET /{$}":       {"GET /"},
}

// sourceRoutes reads the public listener's routes from source: PublicHandler's
// mux patterns and each method and exact path the operator API matches. It
// returns the service listener's own mux patterns separately, because the
// document describes only some of those.
func sourceRoutes(t *testing.T) (routes, serviceRoutes []string) {
	t.Helper()
	fset := token.NewFileSet()
	for _, file := range []string{"server.go", "operator.go"} {
		f, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			switch fn.Name.Name {
			case "PublicHandler", "ServiceHandler":
				into := &routes
				if fn.Name.Name == "ServiceHandler" {
					into = &serviceRoutes
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok || len(call.Args) == 0 {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") {
						return true
					}
					switch arg := call.Args[0].(type) {
					case *ast.BasicLit:
						pattern, _ := strconv.Unquote(arg.Value)
						*into = append(*into, pattern)
					case *ast.Ident:
						*into = append(*into, arg.Name)
					}
					return true
				})
			case "operatorAPI", "operatorDashboardAPI":
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					b, ok := n.(*ast.BinaryExpr)
					if !ok || b.Op != token.LAND {
						return true
					}
					var methods, paths []string
					ast.Inspect(b, func(n ast.Node) bool {
						eq, ok := n.(*ast.BinaryExpr)
						if !ok || eq.Op != token.EQL {
							return true
						}
						field, ok := eq.X.(*ast.SelectorExpr)
						if !ok {
							return true
						}
						switch value := eq.Y.(type) {
						case *ast.SelectorExpr:
							if field.Sel.Name == "Method" {
								methods = append(methods, strings.ToUpper(strings.TrimPrefix(value.Sel.Name, "Method")))
							}
						case *ast.BasicLit:
							if field.Sel.Name == "Path" {
								path, _ := strconv.Unquote(value.Value)
								paths = append(paths, path)
							}
						}
						return true
					})
					for _, method := range methods {
						for _, path := range paths {
							routes = append(routes, method+" "+path)
						}
					}
					return len(methods) == 0 // Outermost method-and-path conjunction only
				})
			}
		}
	}
	return
}

// Every route on the public origin appears in the OpenAPI document, and the
// document lists nothing else.
func TestOpenAPIDocumentCoversPublicRoutes(t *testing.T) {
	var doc struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPIDocument, &doc); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, ops := range doc.Paths {
		for method := range ops {
			documented[strings.ToUpper(method)+" "+path] = true
		}
	}
	served := map[string]bool{
		// The reverse proxy routes these exact paths on the public origin to
		// the service listener.
		"POST " + config.ValidationCallbackPath: true,
		"POST " + config.RevocationCallbackPath: true,
	}
	routes, serviceRoutes := sourceRoutes(t)
	if len(routes) < 15 {
		t.Fatalf("read only %d routes from source: %v", len(routes), routes)
	}
	for _, route := range routes {
		if route == "openAPIPath" {
			route = openAPIPath
		}
		if mounted, ok := publicMounts[route]; ok {
			for _, r := range mounted {
				served[r] = true
			}
			continue
		}
		if !strings.Contains(route, " ") {
			t.Errorf("subtree pattern %q has no OpenAPI mapping", route)
			continue
		}
		served[route] = true
	}
	for route := range served {
		if !documented[route] {
			t.Errorf("route %s is missing from openapi.json", route)
		}
	}
	// The document describes the whole public listener plus the few
	// service-listener routes a resource service calls with its own token, so
	// integrators can find them. Every documented route must exist on one of
	// the two listeners; the other service routes stay undocumented.
	serviceServed := map[string]bool{}
	for _, route := range serviceRoutes {
		serviceServed[route] = true
	}
	for route := range documented {
		if !served[route] && !serviceServed[route] {
			t.Errorf("openapi.json documents %s, which is not served", route)
		}
	}
}
