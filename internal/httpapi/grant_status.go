package httpapi

import (
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
)

// serviceGrantStatus answers whether a grant the calling service owns is still
// active. The service credential alone authorizes it: no agent session exists
// when a service re-checks a grant it is already enforcing.
func (s *Server) serviceGrantStatus(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	result, err := s.authority.ServiceGrantStatus(request.Context(), service, request.PathValue("grant_id"))
	if errors.Is(err, authority.ErrGrantNotFound) {
		writeError(response, http.StatusNotFound, "grant_not_found")
		return
	}
	if err != nil {
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, result)
}
