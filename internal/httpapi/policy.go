package httpapi

import (
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// getPolicy returns the operator policy: request signers, principal issuers,
// Ikat approvers, audit exclusions, the agent-scope switch and request
// limits. Signer and issuer entries carry public keys only.
func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	view, err := s.authority.Policy(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "policy_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// savePolicy replaces the whole policy under an optimistic revision. It is
// validated exactly as startup validates configuration and applies at once.
func (s *Server) savePolicy(w http.ResponseWriter, r *http.Request, subject string) {
	if !s.validCSRF(r) {
		writeError(w, http.StatusForbidden, "csrf_invalid")
		return
	}
	var input struct {
		ExpectedRevision int64          `json:"expected_revision"`
		Policy           *config.Policy `json:"policy"`
	}
	if decodeJSON(r, &input, 160*1024) != nil || input.Policy == nil || input.ExpectedRevision < 1 {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	revision, err := s.authority.SavePolicy(r.Context(), *input.Policy, input.ExpectedRevision, subject)
	var invalid *authority.PolicyInvalidError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"revision": revision})
	case errors.As(err, &invalid):
		writeJSON(w, http.StatusConflict, map[string]any{"error": map[string]string{"code": "policy_invalid", "message": invalid.Reason}})
	case errors.Is(err, store.ErrPolicyConflict), err.Error() == "policy_revision_conflict":
		writeError(w, http.StatusConflict, "policy_revision_conflict")
	default:
		writeError(w, http.StatusInternalServerError, "policy_change_failed")
	}
}
