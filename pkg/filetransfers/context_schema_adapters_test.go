package filetransfers_test

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"

	ft "github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	"github.com/google/jsonschema-go/jsonschema"
)

// The real SDKs publish the upload schema with each operation's context
// schema bound to its operation, and a referencing context schema is refused.
func TestActualSDKUploadSchemasBindContextToOperation(t *testing.T) {
	for _, framework := range []string{"mcp-go-v1.3.0", "go-sdk-v1.8.0"} {
		t.Run(framework, func(t *testing.T) {
			registration, _, _ := adapterRegistration(t, false)
			resolve := registration.Operations["fixture.import"].Resolve
			registration.Operations = map[string]ft.Operation{}
			for _, value := range []string{"alpha", "beta"} {
				id := "import." + value
				schema := fmt.Sprintf(`{"type":"object","additionalProperties":false,"properties":{"value":{"type":"string","const":%q}},"required":["value"]}`, value)
				registration.Operations[id] = ft.Operation{ID: id, Upload: true, MaxFileBytes: 1024, ContextSchema: json.RawMessage(schema), Resolve: resolve}
			}
			server := httptest.NewTLSServer(newAdapterHandler(t, framework, registration))
			defer server.Close()
			listed := adapterRPC(t, server, "2026-07-28", "tools/list", nil)
			var tools []struct {
				Name  string          `json:"name"`
				Input json.RawMessage `json:"inputSchema"`
			}
			if err := json.Unmarshal(listed["tools"], &tools); err != nil {
				t.Fatal(err)
			}
			var raw json.RawMessage
			for _, tool := range tools {
				if tool.Name == "files_prepare_upload" {
					raw = tool.Input
				}
			}
			var schema jsonschema.Schema
			if err := json.Unmarshal(raw, &schema); err != nil {
				t.Fatal(err)
			}
			resolved, err := schema.Resolve(nil)
			if err != nil {
				t.Fatalf("actual SDK schema does not compile: %v", err)
			}
			for _, value := range []string{"alpha", "beta"} {
				args := map[string]any{"operation": "import." + value, "context": map[string]any{"value": value}, "filename": "fixture.bin", "mime_type": ft.ContentType, "size_bytes": float64(1), "sha256": ft.Digest([]byte("x"))}
				if err := resolved.Validate(args); err != nil {
					t.Fatalf("valid %s rejected: %v", value, err)
				}
				other := map[string]string{"alpha": "beta", "beta": "alpha"}[value]
				args["context"] = map[string]any{"value": other}
				if resolved.Validate(args) == nil {
					t.Fatalf("%s accepted the other operation's context", value)
				}
			}
		})
	}
	registration, _, _ := adapterRegistration(t, false)
	op := registration.Operations["fixture.import"]
	op.ContextSchema = json.RawMessage(`{"type":"object","additionalProperties":false,"$defs":{"v":{"type":"string"}},"properties":{"value":{"$ref":"#/$defs/v"}}}`)
	registration.Operations["fixture.import"] = op
	if registration.Register(nil) == nil {
		t.Fatal("registration accepted a referencing context schema")
	}
	if _, err := registration.Call(t.Context(), nil, "files_transfer_status", json.RawMessage(`{"transfer_id":"aaaaaaaa-0000-4000-8000-00000000000b"}`)); err == nil {
		t.Fatal("an invalid registration served a tool call")
	}
}
