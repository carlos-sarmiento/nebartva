package filetransfers

import (
	"context"
	"encoding/json"
	"sort"
)

// Operation defines a domain boundary. Resolve must validate the exact context
// schema and return canonical authorization requirements, never a cached allow.
type Operation struct {
	ID               string
	Upload, Download bool
	MaxFileBytes     int64
	ContextSchema    json.RawMessage
	Resolve          func(context.Context, json.RawMessage) (OperationBinding, error)
}

// MCPAuthorizer uses the resource service's existing MCP Nebartva adapter.
// A nil binding means authenticate only; this is used for an unknown transfer.
type MCPAuthorizer func(context.Context, any, *OperationBinding) (Access, error)

type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
	Annotations map[string]any  `json:"annotations"`
	Meta        map[string]any  `json:"_meta"`
}

// Registrar is the small framework seam; adapters preserve these capabilities
// and metadata through either MCP discovery era without implementing transport.
type Registrar interface {
	SetExtension(string, Capability) error
	AddTool(Tool, func(context.Context, any, json.RawMessage) (any, error)) error
}

// ResourceRegistrar is implemented by registrars that can serve the static
// companion usage resource. The host's MCP authentication protects
// resources/read like any other resource; the library adds no check.
type ResourceRegistrar interface {
	AddTextResource(uri, name, mimeType, text string) error
}

// UsageURI, UsageName, and UsageText are the companion usage resource,
// identical in every language.
const (
	UsageURI  = "skill://nebartva/file-transfers"
	UsageName = "file_transfers_usage"
	UsageText = "# Nebartva file transfers\n\nMCP carries metadata and domain operations. Full-file bytes move over attested\nHTTPS directly between your machine and the resource service.\n\nFor uploads, call files_prepare_upload with the exact operation/context,\nfilename, media type, byte count and canonical unpadded base64url SHA-256.\nSave the descriptor as transfer.json and run:\n\n    nebartva-http upload --metadata transfer.json --file source\n\nThen call the consuming domain tool with transfer_id. Uploading performs no\nprovider effect. Never automatically retry an uncertain provider mutation.\n\nFor downloads, call the domain read/export tool and save result_transfer.\nPoll files_transfer_status while preparing, then run:\n\n    nebartva-http download --metadata transfer.json --file destination\n\nIt verifies the file, then releases the transfer itself. Call\nfiles_release_transfer only after downloading another way or with --keep, and\nfor an upload you abandon. Native previews remain supported; full files never\ntravel inside MCP arguments or results.\nToken clients add --auth ilekun --ilekun-url URL --ilekun-token-file PATH\n--server ALIAS. The private token file is sent only to Ilekun. Never publish\nsignatures or credentials. Local signing remains the default.\n"
)

type Registration struct {
	Store            *Store
	Operations       map[string]Operation
	Authorize        MCPAuthorizer
	Access           string
	Upload, Download bool
}

func (r *Registration) validate() error {
	if r.Store == nil || r.Authorize == nil || (r.Access != "read" && r.Access != "read_write") || (r.Access == "read" && r.Upload) {
		return ErrInvalid
	}
	for id, op := range r.Operations {
		if id != op.ID || !validString(id) || op.Resolve == nil || op.MaxFileBytes < 1 || op.MaxFileBytes > MaxSafeInteger || canonicalSchema(op.ContextSchema) != nil {
			return ErrInvalid
		}
	}
	return nil
}

// canonicalSchema accepts a strict, self-contained object schema: type
// object, additionalProperties false, and no reference or scope keyword
// anywhere, so it can be embedded in the upload tool's schema unchanged.
func canonicalSchema(raw json.RawMessage) error {
	var schema map[string]json.RawMessage
	if DecodeStrict(raw, &schema) != nil || schema == nil {
		return ErrInvalid
	}
	var kind string
	if json.Unmarshal(schema["type"], &kind) != nil || kind != "object" || string(schema["additionalProperties"]) != "false" {
		return ErrInvalid
	}
	var value any
	if json.Unmarshal(raw, &value) != nil || !selfContained(value) {
		return ErrInvalid
	}
	_, err := compileContextSchema(raw)
	return err
}

// referenceKeywords change resolution scope or point elsewhere.
var referenceKeywords = []string{"$ref", "$dynamicRef", "$id", "$dynamicAnchor", "$anchor", "$recursiveRef", "$recursiveAnchor"}

func selfContained(value any) bool {
	switch v := value.(type) {
	case map[string]any:
		for _, keyword := range referenceKeywords {
			if _, found := v[keyword]; found {
				return false
			}
		}
		for _, child := range v {
			if !selfContained(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !selfContained(child) {
				return false
			}
		}
	}
	return true
}

func (r *Registration) Capability() Capability {
	tools := Tools{Status: "files_transfer_status", Release: "files_release_transfer"}
	if r.Upload && r.Access == "read_write" {
		tools.PrepareUpload = "files_prepare_upload"
	}
	return Capability{Role: "resource", Upload: r.Upload && r.Access == "read_write", Download: r.Download, Auth: "nebartva-request", ChunkSizeBytes: ChunkSize, MaxFileBytes: r.Store.limits.MaxFileBytes, Tools: tools}
}
func (r *Registration) Register(registrar Registrar) error {
	if r.validate() != nil || registrar == nil {
		return ErrInvalid
	}
	if err := registrar.SetExtension(ExtensionID, r.Capability()); err != nil {
		return err
	}
	if resources, ok := registrar.(ResourceRegistrar); ok {
		if err := resources.AddTextResource(UsageURI, UsageName, "text/markdown", UsageText); err != nil {
			return err
		}
	}
	for _, tool := range r.Tools() {
		name := tool.Name
		if err := registrar.AddTool(tool, func(ctx context.Context, request any, args json.RawMessage) (any, error) {
			return r.Call(ctx, request, name, args)
		}); err != nil {
			return err
		}
	}
	return nil
}

// Tool descriptions, identical in every language.
const (
	prepareUploadDescription = "Reserve an authorized file upload for one domain operation. Hash the source with canonical unpadded base64url SHA-256, then run nebartva-http upload --metadata transfer.json --file source. The provider effect needs a separate consuming tool; file bytes never travel in MCP."
	statusDescription        = "Read the current state of a transfer owned by this verified agent session. Returns metadata only; bytes move with nebartva-http."
	releaseDescription       = "Release owned file staging. Never deletes provider content, and works for owned downloads through read-only access."
)

func (r *Registration) Tools() []Tool {
	lifecycle := json.RawMessage(`{"type":"object","properties":{"transfer_id":{"type":"string","pattern":"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"}},"required":["transfer_id"],"additionalProperties":false}`)
	makeTool := func(name, kind, description string, schema json.RawMessage, read, idempotent bool) Tool {
		return Tool{Name: name, Description: description, InputSchema: schema, Annotations: map[string]any{"readOnlyHint": read, "destructiveHint": false, "idempotentHint": idempotent, "openWorldHint": false}, Meta: map[string]any{ExtensionID: map[string]string{"kind": kind}}}
	}
	tools := []Tool{makeTool("files_transfer_status", "status", statusDescription, lifecycle, true, true), makeTool("files_release_transfer", "release", releaseDescription, lifecycle, false, true)}
	if r.Upload && r.Access == "read_write" {
		ids := []string{}
		for id, op := range r.Operations {
			if op.Upload {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		branches := []any{}
		for _, id := range ids {
			branches = append(branches, map[string]any{
				"if":   map[string]any{"properties": map[string]any{"operation": map[string]string{"const": id}}, "required": []string{"operation"}},
				"then": map[string]any{"properties": map[string]any{"context": r.Operations[id].ContextSchema}},
			})
		}
		schema := map[string]any{"type": "object", "properties": map[string]any{"operation": map[string]any{"type": "string", "enum": ids}, "context": map[string]string{"type": "object"}, "filename": map[string]any{"type": "string", "minLength": 1, "maxLength": 255}, "mime_type": map[string]string{"type": "string"}, "size_bytes": map[string]any{"type": "integer", "minimum": 0, "maximum": r.Store.limits.MaxFileBytes}, "sha256": map[string]any{"type": "string", "minLength": 43, "maxLength": 43, "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}}, "required": []string{"operation", "context", "filename", "mime_type", "size_bytes", "sha256"}, "additionalProperties": false, "allOf": branches}
		raw, _ := json.Marshal(schema)
		tools = append([]Tool{makeTool("files_prepare_upload", "prepare-upload", prepareUploadDescription, raw, false, false)}, tools...)
	}
	return tools
}
func (r *Registration) resolve(ctx context.Context, id string, context json.RawMessage, upload bool) (OperationBinding, error) {
	op, ok := r.Operations[id]
	if !ok || (upload && !op.Upload) || (!upload && !op.Download) {
		return OperationBinding{}, ErrInvalid
	}
	if validateContext(op.ContextSchema, context) != nil {
		return OperationBinding{}, ErrInvalid
	}
	binding, err := op.Resolve(ctx, context)
	if err != nil {
		return binding, err
	}
	if binding.Operation != id {
		return binding, ErrInvalid
	}
	binding.MaxFileBytes = min(binding.MaxFileBytes, op.MaxFileBytes, r.Store.limits.MaxFileBytes)
	return normalizeBinding(binding, r.Store.limits.MaxFileBytes)
}
func (r *Registration) Call(ctx context.Context, request any, name string, args json.RawMessage) (any, error) {
	if r.validate() != nil {
		return nil, failure("unavailable")
	}
	if name == "files_prepare_upload" {
		if !r.Upload || r.Access != "read_write" {
			return nil, failure("permission_denied")
		}
		input, err := ParsePrepareUpload(args)
		if err != nil {
			return nil, err
		}
		context, _ := json.Marshal(input.Context)
		binding, err := r.resolve(ctx, input.Operation, context, true)
		if err != nil {
			return nil, err
		}
		if json.Unmarshal(binding.Context, &input.Context) != nil {
			return nil, ErrInvalid
		}
		access, err := r.Authorize(ctx, request, &binding)
		if err != nil {
			return nil, err
		}
		return r.Store.ReserveUpload(access, binding, input)
	}
	if name != "files_transfer_status" && name != "files_release_transfer" {
		return nil, ErrInvalid
	}
	if ValidateWire("lifecycle-input", args) != nil {
		return nil, ErrInvalid
	}
	var input struct {
		TransferID string `json:"transfer_id"`
	}
	_ = json.Unmarshal(args, &input)
	binding, _, lookupError := r.Store.bindingForAuthorization(input.TransferID)
	access, err := r.Authorize(ctx, request, binding)
	if err != nil {
		return nil, err
	}
	if lookupError != nil {
		return nil, lookupError
	}
	descriptor, err := r.Store.Status(access, input.TransferID)
	if err != nil {
		return nil, err
	}
	if r.Access == "read" && descriptor.Direction != "download" {
		return nil, failure("permission_denied")
	}
	if name == "files_transfer_status" {
		return descriptor, nil
	}
	released, err := r.Store.Release(access, input.TransferID)
	return map[string]bool{"released": released}, err
}
func (r *Registration) PrepareDownload(ctx context.Context, request any, operation string, context json.RawMessage, filename, mime string, producer DownloadProducer) (Descriptor, error) {
	if r.validate() != nil || !r.Download {
		return Descriptor{}, failure("permission_denied")
	}
	binding, err := r.resolve(ctx, operation, context, false)
	if err != nil {
		return Descriptor{}, err
	}
	access, err := r.Authorize(ctx, request, &binding)
	if err != nil {
		return Descriptor{}, err
	}
	return r.Store.PrepareDownload(ctx, access, binding, filename, mime, producer)
}
func (r *Registration) ConsumeUpload(ctx context.Context, request any, id, operation string, context json.RawMessage, consumer UploadConsumer) (Descriptor, error) {
	if r.validate() != nil || !r.Upload || r.Access != "read_write" {
		return Descriptor{}, failure("permission_denied")
	}
	binding, err := r.resolve(ctx, operation, context, true)
	if err != nil {
		return Descriptor{}, err
	}
	access, err := r.Authorize(ctx, request, &binding)
	if err != nil {
		return Descriptor{}, err
	}
	return r.Store.ConsumeUpload(ctx, access, id, binding, consumer)
}

// ReconcileUpload records the proven outcome of a previously uncertain
// provider mutation, after the service's own operation ledger proves it. It
// authorizes the bound operation like ConsumeUpload and never reruns the
// effect.
func (r *Registration) ReconcileUpload(ctx context.Context, request any, id, operation string, context json.RawMessage, outcome ConsumeOutcome) (Descriptor, error) {
	if r.validate() != nil || !r.Upload || r.Access != "read_write" {
		return Descriptor{}, failure("permission_denied")
	}
	binding, err := r.resolve(ctx, operation, context, true)
	if err != nil {
		return Descriptor{}, err
	}
	access, err := r.Authorize(ctx, request, &binding)
	if err != nil {
		return Descriptor{}, err
	}
	return r.Store.ReconcileUpload(access, id, binding, outcome)
}
