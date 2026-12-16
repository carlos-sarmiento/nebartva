package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

type managementTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations map[string]bool `json:"annotations"`
	Capability  string          `json:"-"`
}

func objectSchema(properties map[string]any, required ...string) map[string]any {
	result := map[string]any{"type": "object", "properties": properties, "additionalProperties": false}
	if len(required) > 0 {
		result["required"] = required
	}
	return result
}
func managementTools() []managementTool {
	str := func(description string) map[string]any {
		return map[string]any{"type": "string", "description": description}
	}
	query := func() map[string]any {
		return map[string]any{
			"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100, "default": 50}, "cursor": str("Opaque next_cursor from the previous page."),
			"from": map[string]any{"type": "string", "format": "date-time"}, "until": map[string]any{"type": "string", "format": "date-time"},
			"filters": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1, "maxItems": 32}},
			"search":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "maxItems": 16},
		}
	}
	id := func() map[string]any { return map[string]any{"id": str("Registered service ID.")} }
	revision := func() map[string]any {
		p := id()
		p["expected_revision"] = map[string]any{"type": "integer", "minimum": 1, "description": "Revision returned by get_service. Stale changes are refused."}
		return p
	}
	service := func(create bool) map[string]any {
		p := id()
		if !create {
			p = revision()
		}
		p["display_name"] = str("Service display name.")
		p["enabled"] = map[string]any{"type": "boolean"}
		p["callback_origin"] = str("The service's HTTPS origin: https:// plus a lowercase host and optional port, with no path, query, fragment, or credentials (for example https://service.example). Nebartva derives the callbacks POST {callback_origin}/.well-known/nebartva/validate and POST {callback_origin}/.well-known/nebartva/revocations; services cannot choose other callback URLs. Registrations may share an origin.")
		p["service_tokens"] = map[string]any{"type": "array", "items": map[string]any{"type": "string", "minLength": 32, "maxLength": 4096}, "maxItems": 32, "description": "Write-only. Omit on create to generate a credential returned once. On edit, provided values replace the active set; omitted/empty preserves it."}
		p["callback_token"] = str("Write-only callback credential. Omit on create to generate one returned once; omitted/empty on edit preserves it.")
		p["expose_principal_on_denial"] = map[string]any{"type": "boolean", "description": "Permit a relay service (a request signer with allow_relay and the same ID) to ask for the verified principal on denials too (include_principal_on_denial on /v1/request-authorize). Refused for any other service. Defaults false on create; omitted on edit preserves it."}
		p["expose_session_id"] = map[string]any{"type": "boolean", "description": "Permit the service to ask for the raw session ID in a verified principal (include_session_id on /v1/request-authorize and /v1/request-authenticate). Defaults false on create; omitted on edit preserves it."}
		p["list_agents"] = map[string]any{"type": "boolean", "description": "Permit the service to read every registered agent ID through GET /v1/agents, which answers with each agent as id and enabled, sorted by id, disabled agents included, and a principal issuer's dotted principals excluded. Defaults false on create; omitted on edit preserves it."}
		return p
	}
	selector := func(single bool) map[string]any {
		p := map[string]any{"reason": map[string]any{"type": "string", "minLength": 1, "maxLength": 500}}
		if single {
			p["id"] = str("Exact grant or pending-request ID.")
		} else {
			p["agent_id"] = str("Only this agent/principal's grants or requests, across its sessions.")
			p["service_id"] = str("Only this service's grants or requests.")
			p["all"] = map[string]any{"type": "boolean", "description": "Explicitly select everything. Cannot be combined with another selector. An empty selector is refused."}
		}
		return p
	}
	def := func(name, description, capability string, p map[string]any, read bool, required ...string) managementTool {
		return managementTool{Name: name, Description: description + " Requires service nebartva-manage, capability " + capability + ", payload {}, scope session (an approved agent grant also covers it).", Capability: capability, InputSchema: objectSchema(p, required...), Annotations: map[string]bool{"readOnlyHint": read, "destructiveHint": !read, "openWorldHint": false}}
	}
	agentID := func() map[string]any {
		return map[string]any{"id": str("Registered agent ID: 1-64 characters of a-z, 0-9, _ or -. Issuer-prefixed principals (dotted IDs) are not registrations and are refused.")}
	}
	agentETag := func() map[string]any {
		p := agentID()
		p["expected_etag"] = str("etag returned by get_agent or list_agents. A change made against a stale read is refused with agent_etag_conflict.")
		return p
	}
	publicKeys := map[string]any{"type": "array", "items": map[string]any{"type": "string", "minLength": 43, "maxLength": 2603}, "minItems": 1, "maxItems": 32, "description": "ML-DSA-65 public keys, each the raw 1952-byte key as base64url without padding (2603 characters). Deprecated Ed25519 keys (32 bytes, 43 characters) are still accepted until existing runtimes migrate and will be removed. The list replaces the active set; include the old and new key together to rotate with overlap, then drop the old one."}
	serviceIdentityID := func() map[string]any {
		return map[string]any{"id": str("Service identity ID: service. followed by the registered service ID, for example service.binder.")}
	}
	serviceIdentityETag := func() map[string]any {
		p := serviceIdentityID()
		p["expected_etag"] = str("etag returned by get_service_identity or list_service_identities. A change made against a stale read is refused with service_identity_etag_conflict.")
		return p
	}
	serviceIdentity := func(create bool) map[string]any {
		p := serviceIdentityID()
		if !create {
			p = serviceIdentityETag()
		}
		p["enabled"] = map[string]any{"type": "boolean", "description": "Defaults true on create; omitted on edit keeps the stored value."}
		p["public_keys"] = map[string]any{"type": "array", "items": map[string]any{"type": "string", "minLength": 2603, "maxLength": 2603}, "minItems": 1, "maxItems": 8, "description": "ML-DSA-65 public keys, each the 1952-byte raw encoding as base64url without padding (2603 characters). The list replaces the active set."}
		return p
	}
	agent := func(create bool) map[string]any {
		p := agentID()
		if !create {
			p = agentETag()
		}
		p["enabled"] = map[string]any{"type": "boolean", "description": "Defaults true on create; omitted on edit keeps the stored value."}
		p["public_keys"] = publicKeys
		return p
	}
	audit := query()
	audit["log"] = map[string]any{"type": "string", "enum": []string{"audit", "authorizations", "requests"}, "default": "audit"}
	tools := []managementTool{
		def("read_audit_log", "Read paginated audit events (filters: event, actor, actor_type, object, object_type), authorization checks (agent, service, decision, scope), or request history (agent, service, status, kind). Filters accept arrays; append _not to exclude values. Times are RFC3339.", authority.ManagementAuditRead, audit, true),
		def("list_services", "List paginated service settings without credentials, including archived registrations. Filters: service, enabled (1/0), archived (1/0).", authority.ManagementServicesRead, query(), true),
		def("get_service", "Read one registration without service or callback credentials, including its current revision, callback_origin, and the read-only validation_url and revocation_url derived from it.", authority.ManagementServicesRead, id(), true, "id"),
		def("create_service", "Register a new service. Generated credentials are returned once; supplied credentials are never echoed. Defaults enabled. The built-in management service is reserved.", authority.ManagementServicesCreate, service(true), false, "id", "display_name", "callback_origin"),
		def("update_service", "Edit a service, preserving omitted settings and credentials. Include both old and new tokens for rotation overlap. Archived registrations cannot be edited.", authority.ManagementServicesManage, service(false), false, "id", "expected_revision"),
		def("disable_service", "Disable service authentication and new access. Existing grants remain stored; use archive to revoke them.", authority.ManagementServicesManage, revision(), false, "id", "expected_revision"),
		def("enable_service", "Enable a disabled, unarchived registration.", authority.ManagementServicesManage, revision(), false, "id", "expected_revision"),
		def("archive_service", "Archive a service, disable its tokens, revoke its active grants, and deny its pending access and release requests. History is retained; archive is terminal.", authority.ManagementServicesManage, revision(), false, "id", "expected_revision"),
		def("delete_service", "Permanently remove a disabled service and settled grant/request history. Requires no active grants or pending access/release requests. Audit and authorization history remain. Refuses services referenced by startup policy.", authority.ManagementServicesManage, revision(), false, "id", "expected_revision"),
		def("list_agents", "List paginated registered agents with their active public keys, enabled state, and etag. Issuer principals are not listed. Filters: agent, enabled (1/0).", authority.ManagementAgentsRead, query(), true),
		def("get_agent", "Read one registered agent: enabled state, active public keys, timestamps, and the etag to pass as expected_etag when changing it.", authority.ManagementAgentsRead, agentID(), true, "id"),
		def("create_agent", "Register a new agent with its public signing keys so it can sign requests to Nebartva. Defaults enabled. Refuses an existing ID, issuer-prefixed IDs, and the caller's own ID. Returns the saved registration.", authority.ManagementAgentsCreate, agent(true), false, "id", "public_keys"),
		def("update_agent", "Replace another agent's public keys (rotate by including old and new together) or enabled state, preserving omitted settings. Adding any key the agent did not already have revokes all of its live grants and denies its pending access and release requests in the same change, so the new key starts with no access; removing keys or changing only enabled does not. Refuses the caller's own registration. Returns the saved registration, its new etag, and the revoked and denied counts.", authority.ManagementAgentsManage, agent(false), false, "id", "expected_etag"),
		def("disable_agent", "Disable another agent: every signature it makes is refused until it is enabled again. Its grants stay stored but cannot be used. Refuses the caller's own registration.", authority.ManagementAgentsManage, agentETag(), false, "id", "expected_etag"),
		def("enable_agent", "Enable a disabled registered agent.", authority.ManagementAgentsManage, agentETag(), false, "id", "expected_etag"),
		def("delete_agent", "Permanently remove a disabled agent, its keys, and its settled grant and request history. Requires no active grants or pending requests. The audit log records the deletion. Refuses agents a request signer allows and the caller's own registration.", authority.ManagementAgentsManage, agentETag(), false, "id", "expected_etag"),
		def("list_service_identities", "List every service identity (service.<name>) with its enabled state, ML-DSA-65 public keys, and etag. Service identities are first-party services that sign their own requests and hold standing grants only; they are not agents. Each service enrolls its own (enrolled_by self) through the service API.", authority.ManagementAgentsRead, map[string]any{}, true),
		def("get_service_identity", "Read one service identity: enabled state, ML-DSA-65 public keys, and the etag to pass as expected_etag when changing it.", authority.ManagementAgentsRead, serviceIdentityID(), true, "id"),
		def("create_service_identity", "Register a service identity with its ML-DSA-65 public keys on a service's behalf. A service normally enrolls itself with PUT /v1/service-identity instead. Defaults enabled. It requests standing grants through the service API (never MCP); they are approved in the operator console. Returns the saved registration and its key IDs.", authority.ManagementAgentsCreate, serviceIdentity(true), false, "id", "public_keys"),
		def("update_service_identity", "Replace a service identity's public keys (rotate by including old and new together) or enabled state, preserving omitted settings. Adding any key it did not already have revokes all of its live grants and denies its pending requests in the same change. Returns the saved registration, its key IDs, its new etag, and the revoked and denied counts.", authority.ManagementAgentsManage, serviceIdentity(false), false, "id", "expected_etag"),
		def("delete_service_identity", "Permanently remove a disabled service identity and its keys. Requires no active grants or pending requests. The audit log records the deletion.", authority.ManagementAgentsManage, serviceIdentityETag(), false, "id", "expected_etag"),
		def("list_grants", "Inspect grants owned by any agent or session, including expired or revoked grants. Filters: agent, service, scope, status (active/expired/revoked).", authority.ManagementGrantsManage, query(), true),
		def("list_requests", "Inspect access and release requests owned by any entity. Filters: agent, service, status, kind (access/release).", authority.ManagementGrantsManage, query(), true),
		def("revoke_grant", "Immediately revoke one active grant, regardless of owner; no further approval is needed. This is the management equivalent of releasing access.", authority.ManagementGrantsManage, selector(true), false, "id", "reason"),
		def("revoke_grants", "Immediately revoke every active grant matching the explicit selector, or all:true. Atomic; emits the owning services' revocation notifications.", authority.ManagementGrantsManage, selector(false), false, "reason"),
	}
	for _, single := range []bool{true, false} {
		p := selector(single)
		p["kind"] = map[string]any{"type": "string", "enum": []string{"access", "release", "all"}, "description": "Which pending request kinds to deny."}
		name := "deny_requests"
		required := []string{"reason", "kind"}
		if single {
			name = "deny_request"
			required = append(required, "id")
		}
		tools = append(tools, def(name, "Deny pending requests owned by any entity. Access denials create no grant; release denials keep the grant active. Bulk calls require an explicit owner/service selector or all:true.", authority.ManagementGrantsManage, p, false, required...))
	}
	return tools
}

func (s *Server) managementMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	body, err := io.ReadAll(io.LimitReader(r.Body, maximumMCPRequestBytes+1))
	var rpc rpcRequest
	if err != nil || len(body) > maximumMCPRequestBytes || strictRaw(body, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.Method == "" {
		writeRPCError(w, nil, -32600, "Invalid Request")
		return
	}
	// Discovery exposes only tool schemas. No registry, audit, or credentials.
	switch rpc.Method {
	case "initialize":
		writeRPC(w, rpc.ID, map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}}, "serverInfo": map[string]any{"name": "nebartva-manage", "version": "1"}})
		return
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
		return
	case "tools/list":
		writeRPC(w, rpc.ID, map[string]any{"tools": managementTools()})
		return
	case "ping":
		writeRPC(w, rpc.ID, map[string]any{})
		return
	case "tools/call":
	default:
		writeRPCError(w, rpc.ID, -32601, "Method not found")
		return
	}
	var call struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		// Meta is the MCP request metadata clients and Ilekun send; it is
		// accepted when it is an object and otherwise ignored.
		Meta json.RawMessage `json:"_meta"`
	}
	if strictRaw(rpc.Params, &call) != nil || call.Name == "" || !optionalObject(call.Meta) {
		writeRPCError(w, rpc.ID, -32602, "Invalid params")
		return
	}
	var tool *managementTool
	for _, t := range managementTools() {
		if t.Name == call.Name {
			copy := t
			tool = &copy
			break
		}
	}
	if tool == nil {
		writeRPCError(w, rpc.ID, -32601, "Method not found")
		return
	}
	// Only the signed request is accepted; operator headers, browser sessions,
	// service bearer credentials and legacy Agent-Session never authorize tools.
	values := r.Header.Values(requestattestation.RequestHeader)
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] || len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Agent-Session")) > 0 || len(r.Header.Values(requestattestation.ApprovalProofHeader)) > 0 {
		writeRPCResultError(w, rpc.ID, "request_attestation_invalid")
		return
	}
	binding, err := requestattestation.NewBinding(r.Method, r.URL.RequestURI(), r.Header, body, r.Header.Get("Idempotency-Key"))
	if err != nil {
		writeRPCResultError(w, rpc.ID, "request_binding_mismatch")
		return
	}
	principal, reason, err := s.authority.AuthorizeManagement(r.Context(), values[0], binding, tool.Capability)
	if err != nil {
		writeRPCResultError(w, rpc.ID, "management_unavailable")
		return
	}
	if principal == nil {
		if reason == "no_matching_grant" {
			writeRPCManagementGrantRequired(w, rpc.ID, tool.Capability, reason)
		} else {
			writeRPCResultError(w, rpc.ID, reason)
		}
		return
	}
	value, err := s.callManagement(r, call.Name, call.Arguments, principal.AgentID)
	if err != nil {
		writeRPCResultError(w, rpc.ID, managementError(err))
		return
	}
	writeRPCResult(w, rpc.ID, value)
}
func writeRPCManagementGrantRequired(w http.ResponseWriter, id json.RawMessage, capability, reason string) {
	detail, _ := json.Marshal(map[string]any{"error": "nebartva_grant_required", "service": domain.ManagementServiceID, "type": capability, "payload": map[string]any{}, "scope": "session", "reason": reason})
	writeRPC(w, id, map[string]any{"isError": true, "content": []map[string]any{{"type": "text", "text": string(detail)}}})
}

type managementQuery struct {
	Limit   int                 `json:"limit,omitempty"`
	Cursor  string              `json:"cursor,omitempty"`
	From    string              `json:"from,omitempty"`
	Until   string              `json:"until,omitempty"`
	Filters map[string][]string `json:"filters,omitempty"`
	Search  []string            `json:"search,omitempty"`
	Log     string              `json:"log,omitempty"`
}

func (q managementQuery) history(fields map[string][]string) (store.HistoryQuery, error) {
	params := url.Values{}
	if q.Limit != 0 {
		params.Set("limit", strconv.Itoa(q.Limit))
	}
	if len(q.Cursor) > 2048 || len(q.Filters) > 32 || len(q.Search) > 16 {
		return store.HistoryQuery{}, errors.New("invalid_filters")
	}
	if q.Cursor != "" {
		params.Set("cursor", q.Cursor)
	}
	if q.From != "" {
		params.Set("from", q.From)
	}
	if q.Until != "" {
		params.Set("until", q.Until)
	}
	for key, values := range q.Filters {
		if len(values) == 0 || len(values) > 32 {
			return store.HistoryQuery{}, errors.New("invalid_filters")
		}
		for _, value := range values {
			if value == "" || len(value) > 256 || strings.Contains(value, ",") {
				return store.HistoryQuery{}, errors.New("invalid_filters")
			}
		}
		params.Add(key, strings.Join(values, ","))
	}
	for _, search := range q.Search {
		if len(search) > 256 {
			return store.HistoryQuery{}, errors.New("invalid_filters")
		}
		params.Add("q", search)
	}
	parsed, ok := historyQuery(params, fields)
	if !ok {
		return parsed, errors.New("invalid_filters")
	}
	return parsed, nil
}
func (s *Server) callManagement(r *http.Request, name string, raw json.RawMessage, actor string) (any, error) {
	invalid := errors.New("invalid_arguments")
	ctx := r.Context()
	switch name {
	case "get_service":
		var in struct {
			ID string `json:"id"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		return s.authority.ManagedService(ctx, in.ID)
	case "create_service", "update_service":
		var in authority.ManagementServiceInput
		if strictRaw(raw, &in) != nil {
			return nil, invalid
		}
		if name == "create_service" && (in.DisplayName == nil || in.CallbackOrigin == nil || in.ExpectedRevision != 0) {
			return nil, invalid
		}
		generated, err := s.authority.SaveManagedService(ctx, in, name == "create_service", actor)
		if err != nil {
			return nil, err
		}
		return map[string]any{"saved": true, "generated_credentials": generated}, nil
	case "enable_service", "disable_service", "archive_service", "delete_service":
		var in struct {
			ID               string `json:"id"`
			ExpectedRevision int64  `json:"expected_revision"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		return s.authority.ManageServiceLifecycle(ctx, strings.TrimSuffix(name, "_service"), in.ID, in.ExpectedRevision, actor)
	case "get_agent":
		var in struct {
			ID string `json:"id"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		return s.authority.ManagedAgent(ctx, in.ID)
	case "create_agent", "update_agent":
		var in authority.ManagementAgentInput
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		if name == "create_agent" && (in.PublicKeys == nil || in.ExpectedETag != "") {
			return nil, invalid
		}
		saved, err := s.authority.SaveManagedAgent(ctx, in, name == "create_agent", actor)
		if err != nil {
			return nil, err
		}
		return map[string]any{"saved": true, "agent": saved.Agent, "revoked_grants": saved.RevokedGrants, "denied_requests": saved.DeniedRequests, "denied_releases": saved.DeniedReleases}, nil
	case "enable_agent", "disable_agent", "delete_agent":
		var in struct {
			ID           string `json:"id"`
			ExpectedETag string `json:"expected_etag"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		return s.authority.ManageAgentLifecycle(ctx, strings.TrimSuffix(name, "_agent"), in.ID, in.ExpectedETag, actor)
	case "list_service_identities":
		if len(raw) != 0 && strictRaw(raw, &struct{}{}) != nil {
			return nil, invalid
		}
		items, err := s.authority.ServiceIdentities(ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{"service_identities": items}, nil
	case "get_service_identity":
		var in struct {
			ID string `json:"id"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		item, err := s.authority.ServiceIdentity(ctx, in.ID)
		if err != nil {
			return nil, err
		}
		return map[string]any{"service_identity": item, "key_ids": authority.ServiceIdentityKeyIDs(item.PublicKeys)}, nil
	case "create_service_identity", "update_service_identity":
		var in authority.ServiceIdentityInput
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		if name == "create_service_identity" && (in.PublicKeys == nil || in.ExpectedETag != "") {
			return nil, invalid
		}
		saved, err := s.authority.SaveServiceIdentity(ctx, in, name == "create_service_identity", "agent", actor)
		if err != nil {
			return nil, err
		}
		return map[string]any{"saved": true, "service_identity": saved.ServiceIdentity, "key_ids": saved.KeyIDs, "revoked_grants": saved.RevokedGrants, "denied_requests": saved.DeniedRequests, "denied_releases": saved.DeniedReleases}, nil
	case "delete_service_identity":
		var in struct {
			ID           string `json:"id"`
			ExpectedETag string `json:"expected_etag"`
		}
		if strictRaw(raw, &in) != nil || in.ID == "" {
			return nil, invalid
		}
		if err := s.authority.DeleteServiceIdentity(ctx, in.ID, in.ExpectedETag, "agent", actor); err != nil {
			return nil, err
		}
		return map[string]any{"deleted": true}, nil
	case "revoke_grant", "revoke_grants", "deny_request", "deny_requests":
		var in struct {
			store.ManagementSelector
			Reason string `json:"reason"`
			Kind   string `json:"kind,omitempty"`
		}
		if strictRaw(raw, &in) != nil || strings.TrimSpace(in.Reason) == "" || len(in.Reason) > 500 {
			return nil, invalid
		}
		single := name == "revoke_grant" || name == "deny_request"
		if single && (in.ID == "" || in.AgentID != "" || in.ServiceID != "" || in.All) || !single && in.ID != "" {
			return nil, invalid
		}
		if strings.HasPrefix(name, "revoke_") {
			if in.Kind != "" {
				return nil, invalid
			}
			n, err := s.authority.RevokeManagedGrants(ctx, in.ManagementSelector, actor, in.Reason)
			return map[string]any{"revoked": n}, err
		}
		n, releases, err := s.authority.DenyManagedRequests(ctx, in.ManagementSelector, in.Kind, actor, in.Reason)
		return map[string]any{"denied_requests": n, "denied_releases": releases}, err
	case "list_services", "list_agents", "list_grants", "list_requests", "read_audit_log":
		var in managementQuery
		if len(raw) == 0 {
			raw = json.RawMessage(`{}`)
		}
		if strictRaw(raw, &in) != nil {
			return nil, invalid
		}
		fields := map[string][]string{}
		requestFields := map[string][]string{"agent": nil, "service": nil, "status": {"pending", "approved", "denied", "expired", "cancelled"}, "kind": {"access", "release"}}
		if name != "read_audit_log" && in.Log != "" {
			return nil, invalid
		}
		switch name {
		case "list_services":
			fields = map[string][]string{"service": nil, "enabled": {"1", "0"}, "archived": {"1", "0"}}
		case "list_agents":
			fields = map[string][]string{"agent": nil, "enabled": {"1", "0"}}
		case "list_grants":
			fields = map[string][]string{"agent": nil, "service": nil, "scope": {"agent", "session"}, "status": {"active", "expired", "revoked"}}
		case "list_requests":
			fields = requestFields
		case "read_audit_log":
			if in.Log == "" {
				in.Log = "audit"
			}
			switch in.Log {
			case "audit":
				fields = map[string][]string{"event": nil, "actor": nil, "actor_type": nil, "object": nil, "object_type": nil}
			case "authorizations":
				fields = map[string][]string{"agent": nil, "service": nil, "decision": {"allow", "deny"}, "scope": {"agent", "session"}}
			case "requests":
				fields = requestFields
			default:
				return nil, invalid
			}
		}
		q, err := in.history(fields)
		if err != nil {
			return nil, err
		}
		switch name {
		case "list_services":
			return s.authority.ManagedServices(ctx, q)
		case "list_agents":
			return s.authority.ManagedAgents(ctx, q)
		case "list_grants":
			return s.authority.ManagedGrants(ctx, q)
		case "list_requests":
			return s.authority.ManagedRequests(ctx, q)
		default:
			return s.authority.ManagementAudit(ctx, in.Log, q)
		}
	}
	return nil, invalid
}
func managementError(err error) string {
	switch err.Error() {
	case "invalid_arguments", "invalid_filters", "invalid_limit", "invalid_cursor", "selector_required", "selector_invalid", "request_kind_invalid", "service_id_reserved", "service_still_referenced", "expected_revision_required", "invalid_id", "invalid_display_name", "invalid_callback_origin", "service_tokens_required", "invalid_credential", "reader_credential_role_conflict", "token_ownership_conflict", "principal_on_denial_requires_relay", "expected_etag_required", "public_keys_required", "invalid_public_key", "agent_id_reserved", "action_invalid", "invalid_service_identity_id":
		return err.Error()
	}
	for _, known := range []error{store.ErrNotFound, store.ErrServiceConflict, store.ErrServiceEnabled, store.ErrServiceHasActiveGrants, store.ErrServiceHasPending, store.ErrAgentExists, store.ErrAgentConflict, store.ErrAgentEnabled, store.ErrAgentHasActiveGrants, store.ErrAgentHasPending, authority.ErrAgentReferenced, authority.ErrAgentSelfManagement, store.ErrServiceIdentityExists, store.ErrServiceIdentityConflict, store.ErrServiceIdentityActive, store.ErrServiceRevocationsUndelivered, store.ErrServiceNotEnrollable} {
		if errors.Is(err, known) {
			return known.Error()
		}
	}
	return "management_operation_rejected"
}

// managementCallbackAuthorized accepts only the management service's dedicated
// callback credential, never a management tool credential.
func (s *Server) managementCallbackAuthorized(w http.ResponseWriter, r *http.Request) bool {
	tokens := r.Header.Values("Authorization")
	if len(tokens) != 1 || !strings.HasPrefix(tokens[0], "Bearer ") || len(r.Header.Values(requestattestation.RequestHeader)) > 0 || !s.authority.ManagementCallbackCredential(r.Context(), strings.TrimPrefix(tokens[0], "Bearer ")) {
		writeError(w, 401, "callback_credential_invalid")
		return false
	}
	return true
}

// managementValidation is nebartva-manage's grant-validation callback, served
// on the service listener at the well-known path of Nebartva's own origin.
func (s *Server) managementValidation(w http.ResponseWriter, r *http.Request) {
	if !s.managementCallbackAuthorized(w, r) {
		return
	}
	var input domain.ValidationRequest
	if decodeJSON(r, &input, 64*1024) != nil {
		writeError(w, 400, "request_invalid")
		return
	}
	writeJSON(w, 200, authority.ValidateManagementCapability(input))
}

// managementRevocation is nebartva-manage's revocation callback. Management
// authorization reads grants from the store on every call and caches nothing,
// so a well-formed, authenticated push is acknowledged and otherwise ignored.
func (s *Server) managementRevocation(w http.ResponseWriter, r *http.Request) {
	if !s.managementCallbackAuthorized(w, r) {
		return
	}
	var input domain.GrantRevocationNotification
	if decodeJSON(r, &input, 16*1024) != nil || input.GrantID == "" {
		writeError(w, 400, "request_invalid")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}
