// Package mcpgo connects the shared file-transfer registration to mcp-go.
// It owns no authentication, storage, streaming or domain mutation logic.
package mcpgo

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Options keeps the resource's existing SDK configuration and extensions.
// Extensions must include every existing extension (for example skills), as
// mcp-go's WithExtensions replaces rather than merges the SDK's private map.
type Options struct {
	ServerOptions []server.ServerOption
	Extensions    map[string]any
}

// NewServer creates and registers a server before it begins serving. Domain
// tools/resources may be registered on the returned SDK server as usual. The
// returned server natively advertises the extension through both initialize and
// server/discover; no custom JSON-RPC methods or response rewrites are added.
func NewServer(name, version string, registration *filetransfers.Registration, options Options) (*server.MCPServer, error) {
	if registration == nil {
		return nil, filetransfers.ErrInvalid
	}
	extensions := maps.Clone(options.Extensions)
	if extensions == nil {
		extensions = map[string]any{}
	}
	sdkOptions := append([]server.ServerOption{}, options.ServerOptions...)
	sdkOptions = append(sdkOptions, server.WithExtensions(extensions))
	sdkServer := server.NewMCPServer(name, version, sdkOptions...)
	adapter := &registrar{server: sdkServer, extensions: extensions}
	if err := registration.Register(adapter); err != nil {
		return nil, err
	}
	return sdkServer, nil
}

type registrar struct {
	server     *server.MCPServer
	extensions map[string]any
}

func (r *registrar) SetExtension(id string, capability filetransfers.Capability) error {
	if capability.Validate() != nil {
		return filetransfers.ErrInvalid
	}
	r.extensions[id] = capability
	server.WithExtensions(r.extensions)(r.server)
	return nil
}
func (r *registrar) AddTool(tool filetransfers.Tool, invoke func(context.Context, any, json.RawMessage) (any, error)) error {
	sdkTool := mcp.NewTool(tool.Name, mcp.WithDescription(tool.Description), mcp.WithRawInputSchema(append(json.RawMessage{}, tool.InputSchema...)))
	sdkTool.Meta = mcp.NewMetaFromMap(tool.Meta)
	read, _ := tool.Annotations["readOnlyHint"].(bool)
	destructive, _ := tool.Annotations["destructiveHint"].(bool)
	open, _ := tool.Annotations["openWorldHint"].(bool)
	idempotent, _ := tool.Annotations["idempotentHint"].(bool)
	sdkTool.Annotations = mcp.ToolAnnotation{ReadOnlyHint: &read, DestructiveHint: &destructive, IdempotentHint: &idempotent, OpenWorldHint: &open}
	r.server.AddTool(sdkTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var arguments json.RawMessage
		if raw, ok := request.GetRawArguments().(json.RawMessage); ok {
			arguments = raw
		} else {
			var err error
			arguments, err = json.Marshal(request.GetRawArguments())
			if err != nil {
				return toolResult(nil, filetransfers.ErrInvalid), nil
			}
		}
		result, err := invoke(ctx, request, arguments)
		return toolResult(result, err), nil
	})
	return nil
}
func toolResult(value any, err error) *mcp.CallToolResult {
	if err != nil {
		value = filetransfers.ErrorResponse(err)
	}
	raw, marshalErr := json.Marshal(value)
	if marshalErr != nil {
		value = filetransfers.ErrorResponse(marshalErr)
		raw, _ = json.Marshal(value)
		err = marshalErr
	}
	result := mcp.NewToolResultStructured(value, string(raw))
	result.IsError = err != nil
	return result
}

func (r *registrar) AddTextResource(uri, name, mimeType, text string) error {
	r.server.AddResource(mcp.NewResource(uri, name, mcp.WithMIMEType(mimeType)), func(context.Context, mcp.ReadResourceRequest) ([]mcp.ResourceContents, error) {
		return []mcp.ResourceContents{mcp.TextResourceContents{URI: uri, MIMEType: mimeType, Text: text}}, nil
	})
	return nil
}
