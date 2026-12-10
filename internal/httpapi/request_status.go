package httpapi

import (
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
)

func (s *Server) serviceRequestStatus(response http.ResponseWriter, request *http.Request) {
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
	result, err := s.authority.ServiceRequestStatus(request.Context(), service, principal, request.PathValue("request_id"))
	if errors.Is(err, authority.ErrRequestNotFound) {
		writeError(response, http.StatusNotFound, "request_not_found")
		return
	}
	if err != nil {
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, result)
}
