package nebartvaresource

import (
	"encoding/json"
	"net/http"
	"strings"
)

// DefaultDiscoveryPaths are the MCP paths whose discovery calls are
// grant-free when no [DiscoveryOptions.Paths] are given.
var DefaultDiscoveryPaths = []string{"/mcp", "/mcp/"}

var baseDiscoveryMethods = map[string]bool{
	"initialize":                true,
	"server/discover":           true,
	"tools/list":                true,
	"skills/list":               true,
	"ping":                      true,
	"notifications/initialized": true,
}

// DiscoveryOptions extends grant-free MCP discovery for a service.
type DiscoveryOptions struct {
	// Paths replaces the default MCP paths (/mcp, /mcp/) when non-empty.
	// Matching is exact on the decoded path.
	Paths []string
	// ExtraMethods are additional grant-free methods, for example
	// prompts/list, resources/list, resources/templates/list, skills/get.
	ExtraMethods []string
	// GetIsDiscovery treats a GET with an empty body on an MCP path (the SSE
	// stream) as discovery.
	GetIsDiscovery bool
}

func (o DiscoveryOptions) paths() []string {
	if len(o.Paths) > 0 {
		return o.Paths
	}
	return DefaultDiscoveryPaths
}

func (o DiscoveryOptions) onPath(path string) bool {
	for _, candidate := range o.paths() {
		if path == candidate {
			return true
		}
	}
	return false
}

// RPCCall is one JSON-RPC 2.0 request object parsed from a request body.
type RPCCall struct {
	// Method is the JSON-RPC method.
	Method string
	// ID is the raw request ID; nil for a notification.
	ID json.RawMessage
	// Params is the raw params value; nil when absent.
	Params json.RawMessage
	object map[string]any
}

// ParseRPCCall parses body as exactly one JSON-RPC 2.0 request object: no
// batch, no duplicate member at any depth, only jsonrpc, id, method, and
// params members, jsonrpc "2.0", a string method, and object params when
// present. It returns nil for anything else.
func ParseRPCCall(body []byte) *RPCCall {
	if len(body) == 0 {
		return nil
	}
	value, err := decodeStrict(body)
	if err != nil {
		return nil
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil
	}
	for key := range object {
		switch key {
		case "jsonrpc", "id", "method", "params":
		default:
			return nil
		}
	}
	method, ok := object["method"].(string)
	if !ok || object["jsonrpc"] != "2.0" {
		return nil
	}
	if params, present := object["params"]; present {
		if _, ok := params.(map[string]any); !ok {
			return nil
		}
	}
	// The body decoded strictly, so re-encoding each member cannot fail.
	var raw map[string]json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return nil
	}
	return &RPCCall{Method: method, ID: raw["id"], Params: raw["params"], object: object}
}

// ToolCall returns the tool name and raw arguments of a tools/call request.
func (c *RPCCall) ToolCall() (name string, arguments json.RawMessage, ok bool) {
	if c == nil || c.Method != "tools/call" || c.Params == nil {
		return "", nil, false
	}
	var params struct {
		Name      *string         `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(c.Params, &params) != nil || params.Name == nil {
		return "", nil, false
	}
	return *params.Name, params.Arguments, true
}

func (c *RPCCall) skillRead() bool {
	if c.Method != "resources/read" {
		return false
	}
	params, _ := c.object["params"].(map[string]any)
	uri, ok := params["uri"].(string)
	return ok && strings.HasPrefix(uri, "skill://")
}

func (c *RPCCall) discovery(options DiscoveryOptions) bool {
	if baseDiscoveryMethods[c.Method] || c.skillRead() {
		return true
	}
	for _, method := range options.ExtraMethods {
		if c.Method == method {
			return true
		}
	}
	return false
}

// IsDiscovery reports whether a request is grant-free MCP discovery: a POST
// to an MCP path whose body is one JSON-RPC 2.0 call (see [ParseRPCCall]) of
// initialize, server/discover, tools/list, skills/list, ping,
// notifications/initialized, resources/read of a skill:// URI, or an extra
// method; or, with GetIsDiscovery, a GET with an empty body on an MCP path.
// Discovery never covers data, effects, or batches.
func IsDiscovery(method, path string, body []byte, options DiscoveryOptions) bool {
	return isDiscovery(method, path, body, ParseRPCCall, options)
}

func isDiscovery(method, path string, body []byte, parse func([]byte) *RPCCall, options DiscoveryOptions) bool {
	if !options.onPath(path) {
		return false
	}
	switch method {
	case http.MethodGet:
		return options.GetIsDiscovery && len(body) == 0
	case http.MethodPost:
		call := parse(body)
		return call != nil && call.discovery(options)
	}
	return false
}
