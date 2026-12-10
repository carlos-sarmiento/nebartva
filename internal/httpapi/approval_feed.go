package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func (s *Server) approvalFeed(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Vary", "Authorization")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, http.StatusMethodNotAllowed, "approval_read_method_invalid")
		return
	}
	credential := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if credential == r.Header.Get("Authorization") || credential == "" {
		writeError(w, http.StatusUnauthorized, "approval_reader_invalid")
		return
	}
	readerID, err := s.authority.AuthenticateApprovalReader(r.Context(), credential)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "approval_reader_invalid")
		return
	}
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "approval_read_unavailable")
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "approval_read_filters_unsupported")
		return
	}
	result, err := s.authority.ApprovalRead(r.Context(), readerID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "approval_read_unavailable")
		return
	}
	// Marshal a bounded response before writing headers; multibyte JSON metadata
	// may reach the byte ceiling before reaching the item ceiling.
	for {
		encoded, err := json.Marshal(result)
		if err != nil {
			writeError(w, http.StatusServiceUnavailable, "approval_read_unavailable")
			return
		}
		if len(encoded) <= 524288 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(encoded)
			return
		}
		if len(result.Items) == 0 {
			writeError(w, http.StatusServiceUnavailable, "approval_read_unavailable")
			return
		}
		result.Items = result.Items[:len(result.Items)-1]
		result.Truncated = true
	}
}
