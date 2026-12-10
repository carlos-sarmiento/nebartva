package httpapi

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

const nebartvaSkillURI = "skill://nebartva/SKILL.md"

//go:embed skills/nebartva/SKILL.md
var nebartvaSkill []byte

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// maximumMCPRequestBytes bounds one authority MCP request body.
const maximumMCPRequestBytes = 1024 * 1024

func (s *Server) mcp(response http.ResponseWriter, request *http.Request) {
	// The exact body bytes are kept: a Nebartva-Request header binds their
	// digest.
	body, err := io.ReadAll(io.LimitReader(request.Body, maximumMCPRequestBytes+1))
	var rpc rpcRequest
	if err != nil || len(body) > maximumMCPRequestBytes || strictRaw(body, &rpc) != nil || rpc.JSONRPC != "2.0" || rpc.Method == "" {
		writeRPCError(response, nil, -32600, "Invalid Request")
		return
	}
	switch rpc.Method {
	case "initialize":
		writeRPC(response, rpc.ID, map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}, "resources": map[string]any{"subscribe": false, "listChanged": false}, "extensions": map[string]any{"io.modelcontextprotocol/skills": map[string]any{}}}, "serverInfo": map[string]any{"name": "nebartva", "version": "v1"}})
	case "notifications/initialized":
		response.WriteHeader(http.StatusAccepted)
	case "tools/list":
		writeRPC(response, rpc.ID, map[string]any{"tools": mcpTools()})
	case "skills/list":
		digest := sha256.Sum256(nebartvaSkill)
		writeRPC(response, rpc.ID, map[string]any{"resultType": "complete", "skills": []map[string]any{{"uri": nebartvaSkillURI, "frontmatter": map[string]any{"name": "nebartva", "description": "Request, inspect, reuse, and release Nebartva capability grants, and use its signed HTTP and MCP proxy CLIs."}, "resources": []map[string]any{{"uri": nebartvaSkillURI, "digest": fmt.Sprintf("sha256:%x", digest), "size": len(nebartvaSkill)}}}}})
	case "resources/read":
		var input struct {
			URI  string          `json:"uri"`
			Meta json.RawMessage `json:"_meta"`
		}
		if strictRaw(rpc.Params, &input) != nil || input.URI != nebartvaSkillURI || !optionalObject(input.Meta) {
			writeRPCError(response, rpc.ID, -32602, "Invalid params")
			return
		}
		writeRPC(response, rpc.ID, map[string]any{"contents": []map[string]any{{"uri": nebartvaSkillURI, "mimeType": "text/markdown", "text": string(nebartvaSkill)}}})
	case "tools/call":
		var call struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(rpc.Params, &call); err != nil || call.Name == "" {
			writeRPCError(response, rpc.ID, -32602, "Invalid params")
			return
		}
		// A Nebartva-Request header, when present, is the only identity
		// source for the call: Agent-Session and Agent-Approval-Assertion are
		// then ignored.
		attested := len(request.Header.Values(requestattestation.RequestHeader)) > 0
		verifyAgent := func() (identity.Principal, string) {
			if attested {
				caller, err := s.attestedCaller(request, body)
				if err != nil {
					return identity.Principal{}, err.Error()
				}
				return caller.Principal, ""
			}
			principal, err := s.authority.VerifyAgent(request.Header.Get("Agent-Session"))
			if err != nil {
				return identity.Principal{}, identityReason(err)
			}
			return principal, ""
		}
		switch call.Name {
		case "list_services":
			if len(call.Arguments) > 0 && strictRaw(call.Arguments, &struct{}{}) != nil {
				writeRPCResultError(response, rpc.ID, "request_invalid")
				return
			}
			if _, code := verifyAgent(); code != "" {
				writeRPCResultError(response, rpc.ID, code)
				return
			}
			services, err := s.authority.ListAgentServices(request.Context())
			if err != nil {
				writeRPCResultError(response, rpc.ID, "authority_unavailable")
				return
			}
			writeRPCResult(response, rpc.ID, map[string]any{"services": services})
		case "request_grant":
			principal, channelValue, code := s.approvalCaller(request, body, attested)
			if code != "" {
				writeRPCResultError(response, rpc.ID, code)
				return
			}
			var input domain.GrantRequestInput
			if err := strictRaw(call.Arguments, &input); err != nil {
				writeRPCResultError(response, rpc.ID, "request_invalid")
				return
			}
			result, err := s.authority.RequestGrant(request.Context(), principal, channelValue, input, "agent", nil)
			if err != nil {
				writeRPCGrantError(response, rpc.ID, err, input.Scope)
				return
			}
			writeRPCResult(response, rpc.ID, result)
		case "grant_status":
			principal, code := verifyAgent()
			if code != "" {
				writeRPCResultError(response, rpc.ID, code)
				return
			}
			grants, err := s.authority.GrantStatus(request.Context(), principal)
			if err != nil {
				writeRPCResultError(response, rpc.ID, "authority_unavailable")
				return
			}
			writeRPCResult(response, rpc.ID, map[string]any{"grants": grants})
		case "release_grant":
			principal, code := verifyAgent()
			if code != "" {
				writeRPCResultError(response, rpc.ID, code)
				return
			}
			var input struct {
				GrantID string `json:"grant_id"`
			}
			if strictRaw(call.Arguments, &input) != nil || input.GrantID == "" {
				writeRPCResultError(response, rpc.ID, "request_invalid")
				return
			}
			result, err := s.authority.Release(request.Context(), input.GrantID, principal)
			if err != nil {
				writeRPCResultError(response, rpc.ID, "grant_not_found")
				return
			}
			writeRPCResult(response, rpc.ID, result)
		default:
			writeRPCError(response, rpc.ID, -32601, "Method not found")
		}
	default:
		writeRPCError(response, rpc.ID, -32601, "Method not found")
	}
}

// attestedCaller verifies the single Nebartva-Request header against the
// request the authority received: its method, path and query, bound headers,
// the exact body bytes, and idempotency key. The error text is the denial
// reason.
func (s *Server) attestedCaller(request *http.Request, body []byte) (authority.AuthorityRequest, error) {
	values := request.Header.Values(requestattestation.RequestHeader)
	if len(values) != 1 || values[0] == "" || strings.TrimSpace(values[0]) != values[0] {
		return authority.AuthorityRequest{}, errors.New("request_attestation_invalid")
	}
	observed, err := requestattestation.NewBinding(request.Method, request.URL.RequestURI(), request.Header, body, request.Header.Get("Idempotency-Key"))
	if err != nil {
		return authority.AuthorityRequest{}, errors.New("request_binding_mismatch")
	}
	return s.authority.AuthenticateAuthorityRequest(request.Context(), values[0], observed)
}

// approvalCaller returns the identity and approval channel for request_grant.
// An attested call takes the channel from the verified local assertion; a
// token call from the authority-audience approval proof. A non-empty code is
// the denial reason.
func (s *Server) approvalCaller(request *http.Request, body []byte, attested bool) (identity.Principal, domain.Channel, string) {
	if attested {
		caller, err := s.attestedCaller(request, body)
		if err != nil {
			return identity.Principal{}, domain.Channel{}, err.Error()
		}
		if caller.ApprovalChannel == nil {
			return identity.Principal{}, domain.Channel{}, "approval_channel_required"
		}
		return caller.Principal, *caller.ApprovalChannel, ""
	}
	principal, channelValue, err := s.authority.VerifyApprovalSession(request.Header.Get(requestattestation.ApprovalProofHeader))
	if err != nil {
		code := err.Error()
		if errors.Is(err, identity.ErrInvalid) {
			code = identityReason(err)
		}
		return identity.Principal{}, domain.Channel{}, code
	}
	return principal, channelValue, ""
}

func mcpTools() []map[string]any {
	return []map[string]any{
		{"name": "list_services", "description": "List registered Nebartva service IDs, display names, and enabled status. Use an ID as the service argument to request_grant; an MCP connection name may differ.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}},
		{"name": "request_grant", "description": "Request human approval for one exact service-defined capability. Agent identity and the current approval channel come from the verified authority approval proof, or from the signed session of the request attestation.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"purpose", "service", "type", "payload", "scope"}, "properties": map[string]any{"purpose": map[string]any{"type": "string", "maxLength": 1000}, "service": map[string]any{"type": "string"}, "type": map[string]any{"type": "string"}, "payload": map[string]any{}, "scope": map[string]any{"enum": []string{"session", "agent"}}, "standing": map[string]any{"type": "boolean"}, "ttl_seconds": map[string]any{"type": "integer", "minimum": 1}, "request_expires_at": map[string]any{"type": "string", "description": "Optional RFC3339 instant after which this pending request lapses. May only shorten the configured pending window, never extend it."}}}},
		{"name": "grant_status", "description": "List active grants eligible for this verified agent or session.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false}},
		{"name": "release_grant", "description": "Request human approval to release one grant owned by this verified agent or session. The grant remains active until approval or expiry.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"grant_id"}, "properties": map[string]any{"grant_id": map[string]any{"type": "string"}}}},
	}
}

// optionalObject reports whether an optional member such as an MCP _meta is
// absent or a JSON object.
func optionalObject(raw json.RawMessage) bool {
	if len(raw) == 0 {
		return true
	}
	var object map[string]json.RawMessage
	return json.Unmarshal(raw, &object) == nil && object != nil
}

func strictRaw(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing")
	}
	return nil
}

func writeRPC(response http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(response, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
func writeRPCError(response http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(response, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}
func writeRPCResult(response http.ResponseWriter, id json.RawMessage, value any) {
	encoded, _ := json.Marshal(value)
	writeRPC(response, id, map[string]any{"content": []map[string]any{{"type": "text", "text": string(encoded)}}})
}
func writeRPCResultError(response http.ResponseWriter, id json.RawMessage, code string) {
	detail := map[string]string{"error": code}
	if message := serviceErrorMessage(code); message != "" {
		detail["message"] = message
	}
	encoded, _ := json.Marshal(detail)
	writeRPC(response, id, map[string]any{"content": []map[string]any{{"type": "text", "text": string(encoded)}}, "isError": true})
}

func writeRPCGrantError(response http.ResponseWriter, id json.RawMessage, err error, requested domain.Scope) {
	detail := map[string]string{"error": err.Error()}
	if message := grantErrorMessage(err, requested); message != "" {
		detail["message"] = message
	}
	encoded, _ := json.Marshal(detail)
	writeRPC(response, id, map[string]any{"content": []map[string]any{{"type": "text", "text": string(encoded)}}, "isError": true})
}
