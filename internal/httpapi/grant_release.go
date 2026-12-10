package httpapi

import (
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
)

func (s *Server) serviceGrantRelease(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	principal, err := s.authority.VerifyAgent(request.Header.Get("Agent-Session"))
	if err != nil {
		writeError(response, http.StatusUnauthorized, identityReason(err))
		return
	}
	result, err := s.authority.ReleaseForService(request.Context(), request.PathValue("grant_id"), service, principal)
	if errors.Is(err, authority.ErrGrantNotFound) {
		writeError(response, http.StatusNotFound, "grant_not_found")
		return
	} else if err != nil {
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, result)
}
