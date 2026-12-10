// Package mcpsdk connects shared file-transfer registration to the official Go
// MCP SDK. It owns no authentication, staging or provider-effect implementation.
package mcpsdk

import (
	"context"
	"encoding/json"

	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// NewServer preserves the service's existing capabilities and SDK options,
// adding the shared lifecycle tools and extension before serving. Domain tools
// and resources may then be added through the normal SDK API. Both protocol
// eras preserve extension capabilities and tool metadata natively in SDK1.8.
func NewServer(implementation *mcp.Implementation, options *mcp.ServerOptions, registration *filetransfers.Registration) (*mcp.Server, error) {
	if implementation == nil || registration == nil {
		return nil, filetransfers.ErrInvalid
	}
	var sdkOptions mcp.ServerOptions
	if options != nil {
		sdkOptions = *options
	}
	capabilities := &mcp.ServerCapabilities{}
	if sdkOptions.Capabilities != nil {
		raw, err := json.Marshal(sdkOptions.Capabilities)
		if err != nil {
			return nil, filetransfers.ErrInvalid
		}
		if json.Unmarshal(raw, capabilities) != nil {
			return nil, filetransfers.ErrInvalid
		}
	}
	sdkOptions.Capabilities = capabilities
	sdkServer := mcp.NewServer(implementation, &sdkOptions)
	if err := registration.Register(&registrar{server: sdkServer, capabilities: capabilities}); err != nil {
		return nil, err
	}
	return sdkServer, nil
}

type registrar struct {
	server       *mcp.Server
	capabilities *mcp.ServerCapabilities
}

func (r *registrar) SetExtension(id string, capability filetransfers.Capability) error {
	if capability.Validate() != nil {
		return filetransfers.ErrInvalid
	}
	raw, err := json.Marshal(capability)
	if err != nil {
		return filetransfers.ErrInvalid
	}
	var settings map[string]any
	if json.Unmarshal(raw, &settings) != nil {
		return filetransfers.ErrInvalid
	}
	r.capabilities.AddExtension(id, settings)
	return nil
}
func (r *registrar) AddTool(tool filetransfers.Tool, invoke func(context.Context, any, json.RawMessage) (any, error)) error {
	read, _ := tool.Annotations["readOnlyHint"].(bool)
	destructive, _ := tool.Annotations["destructiveHint"].(bool)
	open, _ := tool.Annotations["openWorldHint"].(bool)
	idempotent, _ := tool.Annotations["idempotentHint"].(bool)
	sdkTool := &mcp.Tool{Name: tool.Name, Description: tool.Description, InputSchema: append(json.RawMessage{}, tool.InputSchema...), Meta: mcp.Meta(tool.Meta), Annotations: &mcp.ToolAnnotations{ReadOnlyHint: read, DestructiveHint: &destructive, IdempotentHint: idempotent, OpenWorldHint: &open}}
	r.server.AddTool(sdkTool, func(ctx context.Context, request *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if request == nil || request.Params == nil {
			return toolResult(nil, filetransfers.ErrInvalid), nil
		}
		result, err := invoke(ctx, request, request.Params.Arguments)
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
	return &mcp.CallToolResult{StructuredContent: value, Content: []mcp.Content{&mcp.TextContent{Text: string(raw)}}, IsError: err != nil}
}

func (r *registrar) AddTextResource(uri, name, mimeType, text string) error {
	r.server.AddResource(&mcp.Resource{URI: uri, Name: name, MIMEType: mimeType}, func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: uri, MIMEType: mimeType, Text: text}}}, nil
	})
	return nil
}
