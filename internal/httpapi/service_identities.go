package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// Service identities use HTTP only. Enrollment is
// authenticated by the service's own bearer token; grant requests and their
// status by the bearer token and a service identity attestation for audience
// "nebartva" signed over the exact request.

// enrollServiceIdentity serves PUT /v1/service-identity.
func (s *Server) enrollServiceIdentity(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	var input struct {
		PublicKeys []string `json:"public_keys"`
	}
	if err := decodeJSON(request, &input, 64*1024); err != nil {
		writeError(response, http.StatusBadRequest, "request_invalid")
		return
	}
	result, err := s.authority.EnrollServiceIdentity(request.Context(), service, input.PublicKeys)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrServiceNotEnrollable):
		writeError(response, http.StatusForbidden, err.Error())
		return
	case errors.Is(err, authority.ErrServiceIdentityKey), err.Error() == "public_keys_required":
		writeError(response, http.StatusBadRequest, err.Error())
		return
	default:
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	status := http.StatusOK
	if result.Created {
		status = http.StatusCreated
	}
	writeJSON(response, status, result)
}

// serviceIdentity serves GET /v1/service-identity: the caller's own identity.
func (s *Server) serviceIdentity(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	item, err := s.authority.ServiceIdentity(request.Context(), requestattestation.ServiceIdentityPrefix+service.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeError(response, http.StatusNotFound, "service_identity_not_enrolled")
		return
	}
	if err != nil {
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, map[string]any{"service_identity": item, "key_ids": authority.ServiceIdentityKeyIDs(item.PublicKeys)})
}

// attestedServiceIdentity authenticates the bearer token and the attestation
// over the exact request, returning the request body it bound.
func (s *Server) attestedServiceIdentity(response http.ResponseWriter, request *http.Request) (domain.Service, []byte, identity.Principal, bool) {
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return service, nil, identity.Principal{}, false
	}
	values := request.Header.Values(requestattestation.RequestHeader)
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] {
		writeError(response, http.StatusUnauthorized, "request_attestation_invalid")
		return service, nil, identity.Principal{}, false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, 64*1024+1))
	if err != nil || len(body) > 64*1024 {
		writeError(response, http.StatusBadRequest, "request_invalid")
		return service, nil, identity.Principal{}, false
	}
	binding, err := requestattestation.NewBinding(request.Method, request.URL.RequestURI(), request.Header, body, request.Header.Get("Idempotency-Key"))
	if err != nil {
		writeError(response, http.StatusUnauthorized, "request_binding_mismatch")
		return service, nil, identity.Principal{}, false
	}
	principal, err := s.authority.AuthenticateServiceIdentity(request.Context(), service, values[0], binding)
	if err != nil {
		status := http.StatusUnauthorized
		if err.Error() == "authority_unavailable" {
			status = http.StatusServiceUnavailable
		} else if errors.Is(err, authority.ErrServiceIdentityMismatch) {
			status = http.StatusForbidden
		}
		writeError(response, status, err.Error())
		return service, nil, identity.Principal{}, false
	}
	return service, body, principal, true
}

// serviceIdentityGrantRequest serves POST /v1/service-identity/grant-requests.
func (s *Server) serviceIdentityGrantRequest(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	_, body, principal, ok := s.attestedServiceIdentity(response, request)
	if !ok {
		return
	}
	var input authority.ServiceIdentityGrantInput
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || decoder.More() {
		writeError(response, http.StatusBadRequest, "request_invalid")
		return
	}
	result, err := s.authority.RequestServiceIdentityGrant(request.Context(), principal, input)
	if err != nil {
		writeGrantError(response, requestErrorStatus(err), err, domain.ScopeAgent)
		return
	}
	writeJSON(response, http.StatusAccepted, result)
}

// serviceIdentityRequestStatus serves
// GET /v1/service-identity/grant-requests/{request_id}.
func (s *Server) serviceIdentityRequestStatus(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	_, _, principal, ok := s.attestedServiceIdentity(response, request)
	if !ok {
		return
	}
	result, err := s.authority.ServiceIdentityRequestStatus(request.Context(), principal, request.PathValue("request_id"))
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
