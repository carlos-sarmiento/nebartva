package httpapi

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func (s *Server) operatorDashboardAPI(w http.ResponseWriter, r *http.Request, identity operator) bool {
	subject := identity.Principal
	if r.Method == http.MethodGet && r.URL.Path == "/operator/api/authorizations" {
		query, ok := historyQuery(r.URL.Query(), map[string][]string{"agent": nil, "service": nil, "decision": {"allow", "deny"}, "scope": {"agent", "session"}})
		if !ok {
			writeError(w, 400, "invalid_filters")
			return true
		}
		page, err := s.authority.AuthorizationHistory(r.Context(), store.AuthorizationFilter{HistoryQuery: query})
		writeHistory(w, page, err)
		return true
	}
	if r.Method == http.MethodGet && r.URL.Path == "/operator/api/requests" {
		query, ok := historyQuery(r.URL.Query(), map[string][]string{"agent": nil, "service": nil, "status": {"pending", "approved", "denied", "expired", "cancelled"}, "kind": {"access", "release"}})
		if !ok {
			writeError(w, 400, "invalid_filters")
			return true
		}
		page, err := s.authority.RequestHistory(r.Context(), store.RequestFilter{HistoryQuery: query})
		if err == nil {
			// Decisions key on the stable principal. The current operator's
			// own decisions show their current display name beside it; older
			// email-attributed rows and other humans keep their recorded text.
			for _, item := range page.Items {
				if item["decided_by"] == identity.Principal {
					item["decided_by_name"] = identity.Display()
				}
			}
		}
		writeHistory(w, page, err)
		return true
	}
	if r.Method == http.MethodPost && r.URL.Path == "/operator/api/agent-delete" {
		if !s.validCSRF(r) {
			writeError(w, 403, "csrf_invalid")
			return true
		}
		var input struct {
			AgentID string `json:"agent_id"`
		}
		if decodeJSON(r, &input, 16*1024) != nil || input.AgentID == "" {
			writeError(w, 400, "invalid_request")
			return true
		}
		switch err := s.authority.DeleteAgent(r.Context(), input.AgentID, subject); {
		case err == nil:
			writeJSON(w, 200, map[string]any{"deleted": true})
		case errors.Is(err, store.ErrNotFound):
			writeError(w, 404, "agent_not_found")
		case errors.Is(err, store.ErrAgentEnabled), errors.Is(err, store.ErrAgentHasActiveGrants), errors.Is(err, store.ErrAgentHasPending), errors.Is(err, authority.ErrAgentReferenced):
			writeError(w, 409, err.Error())
		default:
			writeError(w, 500, "agent_delete_failed")
		}
		return true
	}
	if r.Method == http.MethodPost && r.URL.Path == "/operator/api/service-delete" {
		if !s.validCSRF(r) {
			writeError(w, 403, "csrf_invalid")
			return true
		}
		var input struct {
			ServiceID string `json:"service_id"`
			Revision  int64  `json:"expected_revision"`
		}
		if decodeJSON(r, &input, 16*1024) != nil || input.ServiceID == "" || input.Revision < 1 {
			writeError(w, 400, "invalid_request")
			return true
		}
		switch err := s.authority.DeleteService(r.Context(), input.ServiceID, input.Revision, subject); {
		case err == nil:
			writeJSON(w, 200, map[string]any{"deleted": true})
		case errors.Is(err, store.ErrNotFound):
			writeError(w, 404, "service_not_found")
		case errors.Is(err, store.ErrServiceEnabled), errors.Is(err, store.ErrServiceHasActiveGrants), errors.Is(err, store.ErrServiceHasPending), errors.Is(err, store.ErrServiceConflict), errors.Is(err, store.ErrServiceRevocationsUndelivered), errors.Is(err, store.ErrServiceIdentityActive):
			writeError(w, 409, err.Error())
		case err.Error() == "service_id_reserved", err.Error() == "service_still_referenced":
			writeError(w, 409, err.Error())
		default:
			writeError(w, 500, "service_delete_failed")
		}
		return true
	}
	if r.Method == http.MethodGet && r.URL.Path == "/operator/api/policy" {
		s.getPolicy(w, r)
		return true
	}
	if r.Method == http.MethodPost && r.URL.Path == "/operator/api/policy" {
		s.savePolicy(w, r, subject)
		return true
	}
	if r.Method == http.MethodGet && r.URL.Path == "/operator/api/approval-readers" {
		s.listApprovalReaders(w, r)
		return true
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/operator/api/approval-readers/create" || r.URL.Path == "/operator/api/approval-readers/rotate" || r.URL.Path == "/operator/api/approval-readers/state" || r.URL.Path == "/operator/api/approval-readers/describe" || r.URL.Path == "/operator/api/approval-readers/delete") {
		s.changeApprovalReader(w, r, subject)
		return true
	}
	if r.Method == http.MethodGet && r.URL.Path == "/operator/api/agent-keys" {
		keys, err := s.authority.AgentKeys(r.Context(), r.URL.Query().Get("id"))
		if err != nil {
			writeError(w, 500, "keys_unavailable")
		} else {
			writeJSON(w, 200, map[string]any{"public_keys": keys})
		}
		return true
	}
	if r.Method == http.MethodPost && (r.URL.Path == "/operator/api/registrations/agent" || r.URL.Path == "/operator/api/registrations/service") {
		if !s.validCSRF(r) {
			writeError(w, 403, "csrf_invalid")
			return true
		}
		var input authority.RegistrationInput
		if decodeJSON(r, &input, 160*1024) != nil {
			writeError(w, 400, "invalid_registration")
			return true
		}
		kind := strings.TrimPrefix(r.URL.Path, "/operator/api/registrations/")
		if err := s.authority.SaveRegistration(r.Context(), kind, input, subject); err != nil {
			writeError(w, 409, "registration_rejected")
			return true
		}
		writeJSON(w, 200, map[string]any{"saved": true})
		return true
	}
	return false
}

// historyQuery parses the filters shared by the operator history endpoints.
// Each field takes comma-separated lists: field=a,b keeps rows that are one
// of them and field_not=a,b rows that are none of them; every occurrence is
// its own clause. fields lists the filterable fields with their allowed
// values, nil for free values. q is repeatable free text, and from and until
// bound the RFC 3339 time window.
func historyQuery(q url.Values, fields map[string][]string) (store.HistoryQuery, bool) {
	query := store.HistoryQuery{Cursor: q.Get("cursor"), Limit: 50, Sort: q.Get("sort"), Direction: q.Get("direction")}
	if query.Direction != "" && query.Direction != "asc" && query.Direction != "desc" {
		return query, false
	}
	if query.Sort != "" && !slices.Contains([]string{"created_at", "agent_id", "service_id", "decision", "scope", "reason", "capability", "requested_option", "purpose", "status", "decided_at"}, query.Sort) {
		return query, false
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			return query, false
		}
		query.Limit = n
	}
	for key, target := range map[string]*time.Time{"from": &query.From, "until": &query.Until} {
		if v := q.Get(key); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return query, false
			}
			*target = t
		}
	}
	if !query.From.IsZero() && !query.Until.IsZero() && query.From.After(query.Until) {
		return query, false
	}
	for key := range q {
		if strings.TrimSuffix(key, "_not") == key {
			if _, ok := fields[key]; !ok && key != "q" && key != "cursor" && key != "limit" && key != "from" && key != "until" && key != "sort" && key != "direction" {
				return query, false
			}
		} else if _, ok := fields[strings.TrimSuffix(key, "_not")]; !ok {
			return query, false
		}
	}
	for field, allowed := range fields {
		for _, exclude := range []bool{false, true} {
			key := field
			if exclude {
				key += "_not"
			}
			for _, list := range q[key] {
				values := strings.Split(list, ",")
				for _, v := range values {
					if v == "" || len(v) > 128 || (allowed != nil && !slices.Contains(allowed, v)) {
						return query, false
					}
				}
				query.Clauses = append(query.Clauses, store.HistoryClause{Field: field, Values: values, Exclude: exclude})
			}
		}
	}
	for _, t := range q["q"] {
		if t == "" || len(t) > 256 {
			return query, false
		}
		query.Text = append(query.Text, t)
	}
	if len(query.Cursor) > 1024 || len(query.Clauses)+len(query.Text) > 20 {
		return query, false
	}
	return query, true
}

func writeHistory(w http.ResponseWriter, page store.AuthorizationPage, err error) {
	if err != nil {
		if err.Error() == "invalid_cursor" || err.Error() == "invalid_filters" {
			writeError(w, 400, err.Error())
		} else {
			writeError(w, 500, "history_unavailable")
		}
		return
	}
	writeJSON(w, 200, page)
}
