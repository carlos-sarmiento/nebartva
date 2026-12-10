package httpapi

import (
	_ "embed"
	"net/http"
)

// openAPIPath serves the public listener's OpenAPI document without
// credentials, at this exact path only.
const openAPIPath = "/.well-known/openapi.json"

//go:embed openapi.json
var openAPIDocument []byte

func serveOpenAPI(response http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		response.Header().Set("Allow", "GET, HEAD")
		writeError(response, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	response.Header().Set("Content-Type", "application/json")
	response.Header().Set("Cache-Control", "public, max-age=300")
	response.WriteHeader(http.StatusOK)
	if request.Method == http.MethodGet {
		_, _ = response.Write(openAPIDocument)
	}
}
