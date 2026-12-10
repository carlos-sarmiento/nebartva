package httpapi

import (
	"errors"
	"net/http"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// listApprovalReaders lists approval feed readers for the operator UI,
// without credentials or their hashes.
func (s *Server) listApprovalReaders(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	readers, err := s.authority.ApprovalReaders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "approval_readers_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"readers": readers})
}

// changeApprovalReader creates, rotates, enables or disables, or deletes a
// reader. Every change needs the operator CSRF token. A generated credential
// is returned exactly once, in the create or rotate response.
func (s *Server) changeApprovalReader(w http.ResponseWriter, r *http.Request, subject string) {
	if !s.validCSRF(r) {
		writeError(w, http.StatusForbidden, "csrf_invalid")
		return
	}
	var input struct {
		ReaderID    string  `json:"reader_id"`
		Enabled     *bool   `json:"enabled,omitempty"`
		Description *string `json:"description,omitempty"`
	}
	// enabled belongs only to state; description is required by describe,
	// optional on create, and refused everywhere else.
	describes := r.URL.Path == "/operator/api/approval-readers/describe"
	if decodeJSON(r, &input, 16*1024) != nil || input.ReaderID == "" || (input.Enabled != nil) != (r.URL.Path == "/operator/api/approval-readers/state") || (describes && input.Description == nil) || (!describes && r.URL.Path != "/operator/api/approval-readers/create" && input.Description != nil) {
		writeError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	var token string
	var err error
	switch r.URL.Path {
	case "/operator/api/approval-readers/create":
		description := ""
		if input.Description != nil {
			description = *input.Description
		}
		token, err = s.authority.CreateApprovalReader(r.Context(), input.ReaderID, description, subject)
	case "/operator/api/approval-readers/rotate":
		token, err = s.authority.RotateApprovalReader(r.Context(), input.ReaderID, subject)
	case "/operator/api/approval-readers/state":
		err = s.authority.SetApprovalReaderEnabled(r.Context(), input.ReaderID, *input.Enabled, subject)
	case "/operator/api/approval-readers/describe":
		err = s.authority.SetApprovalReaderDescription(r.Context(), input.ReaderID, *input.Description, subject)
	default:
		err = s.authority.DeleteApprovalReader(r.Context(), input.ReaderID, subject)
	}
	switch {
	case err == nil && token != "":
		w.Header().Set("Cache-Control", "no-store")
		writeJSON(w, http.StatusOK, map[string]any{"reader_id": input.ReaderID, "token": token})
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"updated": true})
	case errors.Is(err, authority.ErrInvalidApprovalReaderID):
		writeError(w, http.StatusBadRequest, "invalid_reader_id")
	case errors.Is(err, authority.ErrInvalidApprovalReaderDescription):
		writeError(w, http.StatusBadRequest, "invalid_reader_description")
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, "approval_reader_not_found")
	case errors.Is(err, store.ErrApprovalReaderExists):
		writeError(w, http.StatusConflict, "approval_reader_exists")
	case errors.Is(err, store.ErrCredentialReused):
		writeError(w, http.StatusConflict, "credential_reused")
	default:
		writeError(w, http.StatusInternalServerError, "approval_reader_change_failed")
	}
}
