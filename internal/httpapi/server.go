package httpapi

import (
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/serviceclient"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

//go:embed ui/*
var operatorUI embed.FS

type Server struct {
	config    *config.Config
	authority *authority.Authority
	// proxies are the exact reverse proxy peers trusted for browser identity.
	proxies []netip.Addr
	// csrfKey signs operator write tokens. It is random per process: a
	// restart only makes the UI fetch a fresh token before its next write.
	csrfKey []byte
	ui      http.Handler
}

func New(cfg *config.Config, grantAuthority *authority.Authority) (*Server, error) {
	server := &Server{config: cfg, authority: grantAuthority, csrfKey: make([]byte, 32)}
	if _, err := rand.Read(server.csrfKey); err != nil {
		return nil, err
	}
	for _, value := range cfg.Browser.TrustedProxyIPs {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return nil, err
		}
		server.proxies = append(server.proxies, address.Unmap())
	}
	uiFS, err := fs.Sub(operatorUI, "ui")
	if err != nil {
		return nil, err
	}
	server.ui = http.FileServer(http.FS(uiFS))
	return server, nil
}

func (s *Server) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc(openAPIPath, serveOpenAPI)
	mux.Handle("POST /mcp", s.mcpOriginGuard(http.HandlerFunc(s.mcp)))
	mux.Handle("POST /mcp/manage", s.mcpOriginGuard(http.HandlerFunc(s.managementMCP)))
	mux.Handle("/operator/api/", s.operatorMiddleware(http.HandlerFunc(s.operatorAPI)))
	mux.Handle("/operator/", s.operatorMiddleware(http.StripPrefix("/operator/", s.securityHeaders(s.ui))))
	mux.HandleFunc("GET /{$}", func(response http.ResponseWriter, request *http.Request) {
		http.Redirect(response, request, "/operator/", http.StatusSeeOther)
	})
	return s.requestHeaders(mux)
}

func (s *Server) ServiceHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.HandleFunc("GET /v1/signing-keys/{agent_id}", s.signingKeys)
	mux.HandleFunc("POST /v1/authorize", s.authorize)
	// nebartva-manage's derived callbacks. Its callback origin is the
	// public_origin origin, and the reverse proxy routes exactly these two
	// paths on that host to this listener; on the public listener they would
	// fall through to the operator sign-in route.
	mux.HandleFunc("POST "+config.ValidationCallbackPath, s.managementValidation)
	mux.HandleFunc("POST "+config.RevocationCallbackPath, s.managementRevocation)
	mux.HandleFunc("POST /v1/request-authorize", s.authorizeAttested)
	mux.HandleFunc("POST /v1/request-authenticate", s.authenticateAttested)
	mux.HandleFunc("POST /v1/grant-requests", s.serviceGrantRequest)
	mux.HandleFunc("GET /v1/grant-requests/{request_id}", s.serviceRequestStatus)
	mux.HandleFunc("GET /v1/agents", s.agents)
	mux.HandleFunc("PUT /v1/service-identity", s.enrollServiceIdentity)
	mux.HandleFunc("GET /v1/service-identity", s.serviceIdentity)
	mux.HandleFunc("POST /v1/service-identity/grant-requests", s.serviceIdentityGrantRequest)
	mux.HandleFunc("GET /v1/service-identity/grant-requests/{request_id}", s.serviceIdentityRequestStatus)
	mux.HandleFunc("GET /v1/approvals/pending", s.approvalFeed)
	mux.HandleFunc("GET /v1/grants/{grant_id}", s.serviceGrantStatus)
	mux.HandleFunc("POST /v1/grants/{grant_id}/release", s.serviceGrantRelease)
	return s.requestHeaders(mux)
}

func (s *Server) authorizeAttested(response http.ResponseWriter, request *http.Request) {
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeJSON(response, http.StatusUnauthorized, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "service_token_invalid"})
		return
	}
	var input requestattestation.AuthorizationRequest
	if err := decodeJSON(request, &input, 128*1024); err != nil {
		writeJSON(response, http.StatusBadRequest, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "request_attestation_invalid"})
		return
	}
	result, err := s.authority.AuthorizeAttested(request.Context(), service, input)
	if refusal := (*authority.RequestRefusal)(nil); errors.As(err, &refusal) {
		writeJSON(response, http.StatusBadRequest, result)
		return
	}
	if err != nil {
		writeJSON(response, http.StatusServiceUnavailable, requestattestation.AuthorizationResponse{Version: requestattestation.AuthorizationVersion, Allowed: false, Reason: "authority_unavailable"})
		return
	}
	writeJSON(response, http.StatusOK, result)
}

func (s *Server) health(response http.ResponseWriter, request *http.Request) {
	status := http.StatusOK
	state := "ok"
	if !s.authority.Healthy(request.Context()) {
		status = http.StatusServiceUnavailable
		state = "unavailable"
	}
	writeJSON(response, status, map[string]any{"status": state, "service": "nebartva"})
}

func (s *Server) authorize(response http.ResponseWriter, request *http.Request) {
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeJSON(response, http.StatusUnauthorized, domain.AuthorizationResult{Allowed: false, Reason: "service_token_invalid"})
		return
	}
	principal, err := s.authority.VerifyAgent(request.Header.Get("Agent-Session"))
	if err != nil {
		reason := identityReason(err)
		s.authority.RecordAuthorizationFailure(request.Context(), service, nil, "", reason, "")
		writeJSON(response, http.StatusOK, domain.AuthorizationResult{Allowed: false, Reason: reason})
		return
	}
	var input authority.AuthorizeInput
	if err := decodeJSON(request, &input, 64*1024); err != nil {
		s.authority.RecordAuthorizationFailure(request.Context(), service, &principal, "", "payload_invalid", "")
		writeJSON(response, http.StatusBadRequest, domain.AuthorizationResult{Allowed: false, Reason: "payload_invalid"})
		return
	}
	result, err := s.authority.Authorize(request.Context(), service, principal, input)
	if err != nil {
		writeJSON(response, http.StatusServiceUnavailable, domain.AuthorizationResult{Allowed: false, Reason: "authority_unavailable"})
		return
	}
	writeJSON(response, http.StatusOK, result)
}

func (s *Server) serviceGrantRequest(response http.ResponseWriter, request *http.Request) {
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	principal, approvalChannel, err := s.authority.VerifyApprovalSession(request.Header.Get(requestattestation.ApprovalProofHeader))
	if err != nil {
		if errors.Is(err, identity.ErrInvalid) {
			writeError(response, http.StatusUnauthorized, identityReason(err))
		} else {
			writeError(response, http.StatusBadRequest, err.Error())
		}
		return
	}
	var input domain.GrantRequestInput
	if err := decodeJSON(request, &input, 64*1024); err != nil {
		writeError(response, http.StatusBadRequest, "request_invalid")
		return
	}
	result, err := s.authority.RequestGrant(request.Context(), principal, approvalChannel, input, "service", &service)
	if err != nil {
		writeGrantError(response, requestErrorStatus(err), err, input.Scope)
		return
	}
	writeJSON(response, http.StatusAccepted, result)
}

// agents serves GET /v1/agents: every registered agent ID with whether it is
// enabled, for a service whose registration sets list_agents. Ilekun reads it
// as its only source of agent IDs, so the answer is never cached. Ordinary
// agents only: a principal issuer's dotted agent IDs are not registrations.
func (s *Server) agents(response http.ResponseWriter, request *http.Request) {
	response.Header().Set("Cache-Control", "no-store")
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeError(response, http.StatusUnauthorized, "service_token_invalid")
		return
	}
	if !service.ListAgents {
		writeError(response, http.StatusForbidden, "agent_list_not_permitted")
		return
	}
	agents, err := s.authority.AgentList(request.Context())
	if err != nil {
		writeError(response, http.StatusServiceUnavailable, "authority_unavailable")
		return
	}
	writeJSON(response, http.StatusOK, map[string]any{"agents": agents})
}

func (s *Server) serviceFromRequest(request *http.Request) (domain.Service, error) {
	header := request.Header.Get("Authorization")
	if !strings.HasPrefix(header, "Bearer ") || strings.Count(header, " ") != 1 {
		return domain.Service{}, errors.New("service_token_invalid")
	}
	return s.authority.AuthenticateService(request.Context(), strings.TrimPrefix(header, "Bearer "))
}

func (s *Server) operatorAPI(response http.ResponseWriter, request *http.Request) {
	identity, ok := operatorFrom(request.Context())
	if !ok {
		writeError(response, http.StatusUnauthorized, "authentication_required")
		return
	}
	// Every action is attributed to the stable human principal.
	subject := identity.Principal
	if s.operatorDashboardAPI(response, request, identity) {
		return
	}
	switch {
	case request.Method == http.MethodGet && request.URL.Path == "/operator/api/snapshot":
		snapshot, err := s.authority.OperatorSnapshot(request.Context())
		if err != nil {
			writeError(response, http.StatusInternalServerError, "internal_error")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"csrf": s.csrfToken(identity, time.Now()), "operator": map[string]string{"principal": identity.Principal, "name": identity.Display()}, "snapshot": snapshot})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/decisions":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			RequestID        string `json:"request_id"`
			Nonce            string `json:"decision_nonce"`
			OptionIndex      int    `json:"option_index"`
			Approve          bool   `json:"approve"`
			StandingOverride bool   `json:"standing_override"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || s.authority.OperatorDecide(request.Context(), input.RequestID, input.Nonce, subject, input.OptionIndex, input.Approve, input.StandingOverride) != nil {
			writeError(response, http.StatusConflict, "decision_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"settled": true})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/release-decisions":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			RequestID string `json:"request_id"`
			Nonce     string `json:"decision_nonce"`
			Approve   bool   `json:"approve"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || s.authority.OperatorDecideRelease(request.Context(), input.RequestID, input.Nonce, subject, input.Approve) != nil {
			writeError(response, http.StatusConflict, "decision_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"settled": true})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/revocations":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			GrantID string `json:"grant_id"`
			Reason  string `json:"reason"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || s.authority.Revoke(request.Context(), input.GrantID, "human", subject, input.Reason) != nil {
			writeError(response, http.StatusConflict, "revocation_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"revoked": true})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/agent-state":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			AgentID string `json:"agent_id"`
			Enabled bool   `json:"enabled"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || s.authority.SetAgentEnabled(request.Context(), input.AgentID, input.Enabled, subject) != nil {
			writeError(response, http.StatusConflict, "agent_state_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"updated": true})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/service-identity-state":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			ID           string `json:"id"`
			ExpectedETag string `json:"expected_etag"`
			Enabled      bool   `json:"enabled"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || input.ID == "" || input.ExpectedETag == "" {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		enabled := input.Enabled
		if _, err := s.authority.SaveServiceIdentity(request.Context(), authority.ServiceIdentityInput{ID: input.ID, ExpectedETag: input.ExpectedETag, Enabled: &enabled}, false, "human", subject); err != nil {
			writeError(response, http.StatusConflict, "service_identity_state_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"updated": true})
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/service-identity-delete":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			ID           string `json:"id"`
			ExpectedETag string `json:"expected_etag"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || input.ID == "" || input.ExpectedETag == "" {
			writeError(response, http.StatusBadRequest, "invalid_request")
			return
		}
		switch err := s.authority.DeleteServiceIdentity(request.Context(), input.ID, input.ExpectedETag, "human", subject); {
		case err == nil:
			writeJSON(response, http.StatusOK, map[string]any{"deleted": true})
		case errors.Is(err, store.ErrNotFound):
			writeError(response, http.StatusNotFound, "service_identity_not_found")
		case errors.Is(err, store.ErrServiceIdentityActive), errors.Is(err, store.ErrServiceIdentityConflict):
			writeError(response, http.StatusConflict, err.Error())
		default:
			writeError(response, http.StatusInternalServerError, "service_identity_delete_failed")
		}
	case request.Method == http.MethodPost && request.URL.Path == "/operator/api/service-state":
		if !s.validCSRF(request) {
			writeError(response, http.StatusForbidden, "csrf_invalid")
			return
		}
		var input struct {
			ServiceID string `json:"service_id"`
			Enabled   bool   `json:"enabled"`
		}
		if decodeJSON(request, &input, 16*1024) != nil || s.authority.SetServiceEnabled(request.Context(), input.ServiceID, input.Enabled, subject) != nil {
			writeError(response, http.StatusConflict, "service_state_rejected")
			return
		}
		writeJSON(response, http.StatusOK, map[string]any{"updated": true})
	default:
		writeError(response, http.StatusNotFound, "not_found")
	}
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		response.Header().Set("Referrer-Policy", "no-referrer")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(response, request)
	})
}

func (s *Server) requestHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(response, request)
	})
}

// mcpOriginGuard is the DNS-rebinding and cross-site guard for the MCP
// endpoints. It deliberately never looks at the request Host: Nebartva is
// reachable only through the reverse proxy, so the proxy is the trust
// boundary and an alias, internal name, or port on Host is always accepted.
// A browser is told which site it is talking to by Origin, and a non-browser
// MCP client sends no Origin at all, so a request without the header falls
// through to MCP authentication unchanged. One that does carry Origin must
// carry exactly the configured public origin, which is what stops a page on
// another site from driving a credentialed MCP request.
func (s *Server) mcpOriginGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if origins := request.Header.Values("Origin"); len(origins) > 0 && (len(origins) != 1 || origins[0] != s.config.Server.Origin()) {
			writeError(response, http.StatusForbidden, "origin_not_allowed")
			return
		}
		next.ServeHTTP(response, request)
	})
}

func decodeJSON(request *http.Request, destination any, maximum int64) error {
	decoder := json.NewDecoder(io.LimitReader(request.Body, maximum+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func identityReason(err error) string {
	for _, candidate := range []error{identity.ErrRequired, identity.ErrInvalid, identity.ErrTooOld, identity.ErrNotRegistered, identity.ErrDisabled} {
		if errors.Is(err, candidate) {
			return candidate.Error()
		}
	}
	return "agent_token_invalid"
}

func requestErrorStatus(err error) int {
	switch err.Error() {
	case "service_unavailable", "authority_unavailable":
		return http.StatusServiceUnavailable
	case "service_identity_standing_only":
		return http.StatusUnprocessableEntity
	case "service_not_registered":
		return http.StatusNotFound
	default:
		return http.StatusBadRequest
	}
}

func writeError(response http.ResponseWriter, status int, code string) {
	detail := map[string]string{"code": code}
	if message := serviceErrorMessage(code); message != "" {
		detail["message"] = message
	}
	writeJSON(response, status, map[string]any{"error": detail})
}

// grantErrorMessage explains a grant request failure. requested is the
// scope the caller asked for, so a scope rejection points at the other one.
func grantErrorMessage(err error, requested domain.Scope) string {
	var rejection *serviceclient.RejectionError
	if errors.As(err, &rejection) {
		switch rejection.Code {
		case "scope_unsupported":
			switch requested {
			case domain.ScopeSession:
				return "The service does not accept scope=session for this caller and capability. Retry with scope=agent, either standing=false with a finite ttl_seconds or, where the capability supports standing access, standing=true with no ttl_seconds. Callers authenticated by an issued token, such as Ilekun token principals, always use scope=agent."
			case domain.ScopeAgent:
				return "The service does not accept scope=agent for this caller and capability. Retry with scope=session, standing=false, and a finite ttl_seconds."
			}
			return "The service does not accept the requested scope for this caller and capability. Retry with the other scope: scope=session with a finite ttl_seconds, or scope=agent."
		case "standing_unsupported":
			return "This capability does not support standing access. Retry with scope=session, standing=false, and a finite ttl_seconds."
		case "ttl_out_of_range":
			return fmt.Sprintf("This service accepts ttl_seconds from 1 through %d. Retry with a value in that range.", rejection.MaxTTLSeconds)
		case "capability_invalid":
			return "The service rejected this capability type or payload. Check the service skill and tool schema for supported types and required payload fields."
		case "request_invalid":
			return "The service could not parse this grant request. Check its required fields and JSON types."
		}
	}
	return serviceErrorMessage(err.Error())
}

func writeGrantError(response http.ResponseWriter, status int, err error, requested domain.Scope) {
	detail := map[string]string{"code": err.Error()}
	if message := grantErrorMessage(err, requested); message != "" {
		detail["message"] = message
	}
	writeJSON(response, status, map[string]any{"error": detail})
}

func serviceErrorMessage(code string) string {
	switch code {
	case "service_not_registered":
		return "No service is registered under that ID. Call list_services to find the registered service ID."
	case "service_unavailable":
		return "The service is registered but disabled or its grant validation callback is unavailable. Report the service failure to the operator."
	case "validation_rejected":
		return "The service rejected this grant request. Check its skill for supported capability types, payloads, scope, and duration."
	case "request_invalid":
		return "The request has missing or invalid fields. Check the tool schema, including purpose, service, type, payload, and scope."
	case "payload_invalid":
		return "The payload must be valid JSON within the configured size and depth limits."
	case "scope_invalid":
		return "Set scope to session or agent. The chosen service may impose a narrower limit."
	case "duration_invalid":
		return "For a finite grant, set standing=false and a positive ttl_seconds. Standing grants require scope=agent and no ttl_seconds."
	case "approval_channel_required":
		return "A verified approval channel is required. Start this request from an agent session with an approval channel configured."
	case "authority_unavailable":
		return "The grant authority is temporarily unavailable. Retry later or report this to the operator."
	case "validation_invalid", "validation_unavailable":
		return "The service validation callback failed. Report this to the operator."
	case "grant_not_found":
		return "No grant with that ID is available to this agent session. Check grant_status for active grant IDs."
	case "service_identity_mismatch":
		return "The requested service does not match the authenticated service identity. Use that service's registered ID."
	case "service_identity_standing_only":
		return "A service identity holds standing agent-scoped grants only. Omit scope, standing and ttl_seconds."
	case "service_identity_http_only":
		return "MCP is for agents. A service identity requests grants through POST /v1/service-identity/grant-requests on the service API."
	case "service_not_enrollable":
		return "Only an enabled, registered resource service can enroll its service identity."
	case "service_identity_not_enrolled":
		return "This service has not enrolled a service identity. Enroll with PUT /v1/service-identity."
	case "agent_token_required", "agent_token_invalid", "agent_token_too_old", "agent_not_registered", "agent_disabled":
		return "A valid registered agent session is required. Reconnect or ask the operator to check the agent registration."
	case "request_attestation_invalid", "request_binding_mismatch", "relay_inbound_unconsumed", "replay_detected", "replay_conflict":
		return "The signed Nebartva-Request header was rejected. Retry with a freshly signed request; report the error code to the operator if it persists."
	case "service_token_invalid":
		return "The service credential is missing or invalid. Ask the operator to check service authentication."
	case "agent_list_not_permitted":
		return "This service is not permitted to list agents. Ask the operator to enable list_agents on its registration."
	case "request_not_found":
		return "No matching request is available to this session. Check the request ID and its expiry."
	case "request_origin_invalid":
		return "The request origin or service identity does not match the authenticated caller. Check the registered service and transport."
	case "internal_error", "history_unavailable", "keys_unavailable":
		return "The authority could not complete this operation. Retry later or report the failure to the operator."
	case "authentication_required":
		return "This operator session is missing or was not verified by the gateway. Sign in again."
	case "group_not_allowed":
		return "This account is not in a group allowed to use the Nebartva operator UI."
	case "csrf_invalid":
		return "This write was not same-origin or its operator token expired. Refresh the operator view and try again."
	case "origin_not_allowed":
		return "The Origin header on this MCP request is not Nebartva's public origin. Call the MCP endpoint from a non-browser client, or from a page served at that exact origin."
	case "decision_rejected", "revocation_rejected", "agent_state_rejected", "service_state_rejected", "registration_rejected":
		return "The requested state change was rejected. Refresh the operator view and check the current state."
	case "invalid_filters", "invalid_cursor":
		return "The history filter or cursor is invalid. Reset the filter and reload the first page."
	case "invalid_registration":
		return "The service registration has invalid or missing fields. Check the operator form and configured credentials."
	case "not_found":
		return "The requested resource was not found. Check the URL and identifier."
	default:
		return "The request could not be completed. Check the supplied fields and report the error code to the operator if it persists."
	}
}

func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}

func (s *Server) authenticateAttested(response http.ResponseWriter, request *http.Request) {
	service, err := s.serviceFromRequest(request)
	if err != nil {
		writeJSON(response, http.StatusUnauthorized, requestattestation.AuthenticationResponse{Version: requestattestation.AuthenticationVersion, Reason: "service_token_invalid"})
		return
	}
	var input requestattestation.AuthenticationRequest
	if err := decodeJSON(request, &input, 128*1024); err != nil {
		writeJSON(response, http.StatusBadRequest, requestattestation.AuthenticationResponse{Version: requestattestation.AuthenticationVersion, Reason: "request_attestation_invalid"})
		return
	}
	result, err := s.authority.AuthenticateAttested(request.Context(), service, input)
	if refusal := (*authority.RequestRefusal)(nil); errors.As(err, &refusal) {
		writeJSON(response, http.StatusBadRequest, result)
		return
	}
	if err != nil {
		writeJSON(response, http.StatusServiceUnavailable, requestattestation.AuthenticationResponse{Version: requestattestation.AuthenticationVersion, Reason: "authority_unavailable"})
		return
	}
	writeJSON(response, http.StatusOK, result)
}
