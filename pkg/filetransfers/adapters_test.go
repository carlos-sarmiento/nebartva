package filetransfers_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ft "github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers/mcpgo"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers/mcpsdk"
	mark "github.com/mark3labs/mcp-go/mcp"
	marksrv "github.com/mark3labs/mcp-go/server"
	official "github.com/modelcontextprotocol/go-sdk/mcp"
)

func adapterRegistration(t *testing.T, readonly bool) (*ft.Registration, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	store, e := ft.NewStore(ft.StoreOptions{Directory: filepath.Join(t.TempDir(), "staging"), Origin: "https://files.example.test", ServiceID: "fixture-files"})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { store.Close() })
	calls := &atomic.Int32{}
	allow := &atomic.Bool{}
	allow.Store(true)
	operation := ft.Operation{ID: "fixture.import", Upload: true, Download: true, MaxFileBytes: 1024, ContextSchema: json.RawMessage(`{"type":"object","properties":{"account":{"type":"string"}},"required":["account"],"additionalProperties":false}`), Resolve: func(_ context.Context, raw json.RawMessage) (ft.OperationBinding, error) {
		var context struct {
			Account string `json:"account"`
		}
		if ft.DecodeStrict(raw, &context) != nil || context.Account != "fixture" {
			return ft.OperationBinding{}, ft.ErrInvalid
		}
		return ft.OperationBinding{Operation: "fixture.import", Context: raw, Authorization: json.RawMessage(`{"type":"fixture.access"}`), MaxFileBytes: 1024}, nil
	}}
	registration := &ft.Registration{Store: store, Operations: map[string]ft.Operation{operation.ID: operation}, Access: "read_write", Upload: true, Download: true, Authorize: func(_ context.Context, request any, _ *ft.OperationBinding) (ft.Access, error) {
		calls.Add(1)
		var headers http.Header
		switch r := request.(type) {
		case mark.CallToolRequest:
			headers = r.Header
		case *official.CallToolRequest:
			if r.Extra != nil {
				headers = r.Extra.Header
			}
		default:
			t.Errorf("unexpected original SDK request %T", request)
		}
		if headers.Get("Nebartva-Request") != "synthetic-adapter-attestation" {
			return ft.Access{}, &ft.StoreError{TransferError: ft.TransferError{Code: "unauthenticated", Message: "Missing fixture identity"}}
		}
		if !allow.Load() {
			return ft.Access{}, errors.New("secret-authority-diagnostics")
		}
		return ft.Access{AgentID: "synthetic-agent", Session: "synthetic-session", GrantDeadline: time.Now().Add(time.Hour)}, nil
	}}
	if readonly {
		registration.Access = "read"
		registration.Upload = false
	}
	return registration, calls, allow
}

func newAdapterHandler(t *testing.T, framework string, registration *ft.Registration) http.Handler {
	t.Helper()
	switch framework {
	case "mcp-go-v1.3.0":
		server, e := mcpgo.NewServer("fixture", "2026.11.05", registration, mcpgo.Options{Extensions: map[string]any{"io.modelcontextprotocol/skills": map[string]any{}}, ServerOptions: []marksrv.ServerOption{marksrv.WithToolCapabilities(false)}})
		if e != nil {
			t.Fatal(e)
		}
		return marksrv.NewStreamableHTTPServer(server, marksrv.WithStateLess(true))
	case "go-sdk-v1.8.0":
		capabilities := &official.ServerCapabilities{}
		capabilities.AddExtension("io.modelcontextprotocol/skills", map[string]any{})
		server, e := mcpsdk.NewServer(&official.Implementation{Name: "fixture", Version: "2026.11.05"}, &official.ServerOptions{Capabilities: capabilities}, registration)
		if e != nil {
			t.Fatal(e)
		}
		if _, exists := capabilities.Extensions[ft.ExtensionID]; exists {
			t.Fatal("adapter mutated caller's capability map")
		}
		return official.NewStreamableHTTPHandler(func(*http.Request) *official.Server { return server }, &official.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
	default:
		t.Fatal("unknown framework")
		return nil
	}
}

func adapterRPC(t *testing.T, server *httptest.Server, protocol, method string, parameters map[string]any) map[string]json.RawMessage {
	t.Helper()
	if parameters == nil {
		parameters = map[string]any{}
	}
	if protocol == "2026-07-28" {
		parameters["_meta"] = map[string]any{"io.modelcontextprotocol/protocolVersion": protocol, "io.modelcontextprotocol/clientInfo": map[string]string{"name": "fixture", "version": "2026.11.05"}, "io.modelcontextprotocol/clientCapabilities": map[string]any{"extensions": map[string]any{ft.ExtensionID: map[string]any{}}}}
	}
	raw, e := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": parameters})
	if e != nil {
		t.Fatal(e)
	}
	request, e := http.NewRequestWithContext(t.Context(), "POST", server.URL, bytes.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	request.Header.Set("MCP-Protocol-Version", protocol)
	request.Header.Set("Nebartva-Request", "synthetic-adapter-attestation")
	if protocol == "2026-07-28" {
		request.Header.Set("Mcp-Method", method)
		if name, ok := parameters["name"].(string); ok {
			request.Header.Set("Mcp-Name", name)
		}
	}
	response, e := server.Client().Do(request)
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	body, e := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if e != nil {
		t.Fatal(e)
	}
	if response.StatusCode != 200 {
		t.Fatalf("%s status=%d body=%s", method, response.StatusCode, body)
	}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		scan := bufio.NewScanner(bytes.NewReader(body))
		for scan.Scan() {
			if strings.HasPrefix(scan.Text(), "data:") {
				body = []byte(strings.TrimSpace(strings.TrimPrefix(scan.Text(), "data:")))
				break
			}
		}
	}
	var envelope map[string]json.RawMessage
	if e = json.Unmarshal(body, &envelope); e != nil {
		t.Fatalf("decode %s: %v", body, e)
	}
	if raw, exists := envelope["error"]; exists {
		t.Fatalf("%s RPC error=%s", method, raw)
	}
	var result map[string]json.RawMessage
	if e = json.Unmarshal(envelope["result"], &result); e != nil {
		t.Fatal(e)
	}
	return result
}

func TestActualGoSDKAdaptersPreserveBothProtocolEras(t *testing.T) {
	for _, framework := range []string{"mcp-go-v1.3.0", "go-sdk-v1.8.0"} {
		for _, protocol := range []string{"2026-07-28", "2025-11-25"} {
			for _, readonly := range []bool{false, true} {
				name := framework + "/" + protocol
				if readonly {
					name += "/read"
				}
				t.Run(name, func(t *testing.T) {
					registration, calls, allow := adapterRegistration(t, readonly)
					server := httptest.NewTLSServer(newAdapterHandler(t, framework, registration))
					defer server.Close()
					var discovery map[string]json.RawMessage
					if protocol == "2026-07-28" {
						discovery = adapterRPC(t, server, protocol, "server/discover", nil)
					} else {
						discovery = adapterRPC(t, server, protocol, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "fixture", "version": "2026.11.05"}})
					}
					var capabilities struct {
						Extensions map[string]json.RawMessage `json:"extensions"`
					}
					if e := json.Unmarshal(discovery["capabilities"], &capabilities); e != nil {
						t.Fatal(e)
					}
					var transfer ft.Capability
					if e := json.Unmarshal(capabilities.Extensions[ft.ExtensionID], &transfer); e != nil || transfer.Validate() != nil {
						t.Fatalf("extension lost: %s err=%v", discovery["capabilities"], e)
					}
					if _, ok := capabilities.Extensions["io.modelcontextprotocol/skills"]; !ok {
						t.Fatal("existing skills extension was clobbered")
					}
					if transfer.Upload == readonly {
						t.Fatal("upload policy lost")
					}
					listed := adapterRPC(t, server, protocol, "tools/list", nil)
					var tools []struct {
						Name        string                     `json:"name"`
						Meta        map[string]json.RawMessage `json:"_meta"`
						Input       json.RawMessage            `json:"inputSchema"`
						Annotations map[string]any             `json:"annotations"`
					}
					if e := json.Unmarshal(listed["tools"], &tools); e != nil {
						t.Fatal(e)
					}
					expected := 3
					if readonly {
						expected = 2
					}
					if len(tools) != expected {
						t.Fatalf("tools=%d expected=%d", len(tools), expected)
					}
					for _, tool := range tools {
						if e := ft.ValidateWire("tool-metadata", tool.Meta[ft.ExtensionID]); e != nil {
							t.Fatalf("metadata missing for %s", tool.Name)
						}
						if len(tool.Input) == 0 {
							t.Fatal("tool schema lost")
						}
					}
					if captureDir := os.Getenv("NEBARTVA_CAPTURE_GO_SDK_FIXTURES"); captureDir != "" {
						capture := map[string]any{"provenance": "Actual installed SDK serialization over local TLS with synthetic registration and authority; not production system-test evidence.", "framework": framework, "protocol": protocol, "readonly": readonly, "capabilities": discovery["capabilities"], "tools": listed["tools"]}
						raw, e := json.MarshalIndent(capture, "", "  ")
						if e != nil {
							t.Fatal(e)
						}
						filename := framework + "-" + protocol
						if readonly {
							filename += "-read"
						} else {
							filename += "-full"
						}
						if e = os.MkdirAll(captureDir, 0700); e != nil {
							t.Fatal(e)
						}
						if e = os.WriteFile(filepath.Join(captureDir, filename+".json"), append(raw, '\n'), 0600); e != nil {
							t.Fatal(e)
						}
					}
					if readonly {
						return
					}
					input := ft.PrepareUpload{Operation: "fixture.import", Context: map[string]json.RawMessage{"account": json.RawMessage(`"fixture"`)}, Filename: "fixture.bin", MIMEType: ft.ContentType, SizeBytes: 0, SHA256: ft.Digest(nil)}
					prepared := adapterRPC(t, server, protocol, "tools/call", map[string]any{"name": "files_prepare_upload", "arguments": input})
					descriptor, e := ft.ParseDescriptor(prepared["structuredContent"], "https://files.example.test")
					if e != nil {
						t.Fatalf("prepared=%s error=%v", prepared["structuredContent"], e)
					}
					if calls.Load() != 1 {
						t.Fatalf("authorization calls=%d", calls.Load())
					}
					result := adapterRPC(t, server, protocol, "tools/call", map[string]any{"name": "files_release_transfer", "arguments": map[string]string{"transfer_id": descriptor.TransferID}})
					if string(result["structuredContent"]) != "{\"released\":true}" {
						t.Fatalf("release=%s", result["structuredContent"])
					}
					if calls.Load() != 2 {
						t.Fatalf("cleanup authorization calls=%d", calls.Load())
					}
					allow.Store(false)
					denied := adapterRPC(t, server, protocol, "tools/call", map[string]any{"name": "files_prepare_upload", "arguments": input})
					if string(denied["isError"]) != "true" || strings.Contains(string(denied["content"]), "secret") {
						t.Fatalf("unsafe denial=%v", denied)
					}
				})
			}
		}
	}
}

func TestIlekunSignerModernMetadataAcceptedByActualSDKs(t *testing.T) {
	for _, framework := range []string{"mcp-go-v1.3.0", "go-sdk-v1.8.0"} {
		t.Run(framework, func(t *testing.T) {
			registration, _, _ := adapterRegistration(t, false)
			// A small real SDK gateway tool verifies the native client protocol envelope;
			// the authority and service inventory remain synthetic validation inputs.
			var handler http.Handler
			if framework == "mcp-go-v1.3.0" {
				server, e := mcpgo.NewServer("fixture", "2026.11.05", registration, mcpgo.Options{})
				if e != nil {
					t.Fatal(e)
				}
				server.AddTool(mark.NewTool("ilekun__file_services"), func(context.Context, mark.CallToolRequest) (*mark.CallToolResult, error) {
					return mark.NewToolResultStructured(ft.FileServices{Services: []ft.FileService{}, Unavailable: []string{}}, `{"services":[],"unavailable":[]}`), nil
				})
				handler = marksrv.NewStreamableHTTPServer(server, marksrv.WithStateLess(true))
			} else {
				server, e := mcpsdk.NewServer(&official.Implementation{Name: "fixture", Version: "2026.11.05"}, nil, registration)
				if e != nil {
					t.Fatal(e)
				}
				server.AddTool(&official.Tool{Name: "ilekun__file_services", InputSchema: json.RawMessage(`{"type":"object","additionalProperties":false}`)}, func(context.Context, *official.CallToolRequest) (*official.CallToolResult, error) {
					return &official.CallToolResult{StructuredContent: ft.FileServices{Services: []ft.FileService{}, Unavailable: []string{}}, Content: []official.Content{&official.TextContent{Text: `{"services":[],"unavailable":[]}`}}}, nil
				})
				handler = official.NewStreamableHTTPHandler(func(*http.Request) *official.Server { return server }, &official.StreamableHTTPOptions{Stateless: true, JSONResponse: true})
			}
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			tokenFile := filepath.Join(t.TempDir(), "credential")
			if e := os.WriteFile(tokenFile, []byte("synthetic-token"), 0600); e != nil {
				t.Fatal(e)
			}
			signer := ft.IlekunSigner{Endpoint: server.URL, TokenFile: tokenFile, HTTP: server.Client()}
			if _, e := signer.Services(t.Context()); e != nil {
				t.Fatal("actual SDK rejected modern client metadata/headers", e)
			}
		})
	}
}
