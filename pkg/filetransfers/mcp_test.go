package filetransfers

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
)

func fixtureRegistration(t *testing.T) (*Registration, Access) {
	s, access, _ := httpStore(t)
	operation := Operation{ID: "fixture", Upload: true, Download: true, MaxFileBytes: DefaultMaxFileBytes, ContextSchema: json.RawMessage(`{"type":"object","properties":{"account":{"type":"string"}},"required":["account"],"additionalProperties":false}`), Resolve: func(_ context.Context, raw json.RawMessage) (OperationBinding, error) {
		var context struct {
			Account string `json:"account"`
		}
		if DecodeStrict(raw, &context) != nil || context.Account == "" {
			return OperationBinding{}, ErrInvalid
		}
		// A service may canonicalize aliases before binding a reservation.
		if context.Account == "alias" {
			context.Account = "canonical"
		}
		canonical, _ := json.Marshal(context)
		return OperationBinding{Operation: "fixture", Context: canonical, Authorization: json.RawMessage(`{"type":"synthetic"}`), MaxFileBytes: DefaultMaxFileBytes}, nil
	}}
	r := &Registration{Store: s, Operations: map[string]Operation{"fixture": operation}, Access: "read_write", Upload: true, Download: true, Authorize: func(context.Context, any, *OperationBinding) (Access, error) { return access, nil }}
	return r, access
}
func TestMCPReservationCanonicalContextAndSession(t *testing.T) {
	r, access := fixtureRegistration(t)
	input := map[string]any{"operation": "fixture", "context": map[string]string{"account": "alias"}, "filename": "fixture.bin", "mime_type": ContentType, "size_bytes": 3, "sha256": Digest([]byte("abc"))}
	raw, _ := json.Marshal(input)
	result, err := r.Call(context.Background(), nil, "files_prepare_upload", raw)
	if err != nil {
		t.Fatal(err)
	}
	descriptor := result.(Descriptor)
	binding, err := r.Store.RequestBinding(access, descriptor.TransferID)
	if err != nil || string(binding.Context) != `{"account":"canonical"}` {
		t.Fatalf("context not canonical: %s %v", binding.Context, err)
	}
	if _, err := r.Store.Receive(context.Background(), access, descriptor.TransferID, nil, Digest([]byte("abc")), strings.NewReader("abc")); err != nil {
		t.Fatal(err)
	}
	called := false
	_, err = r.ConsumeUpload(context.Background(), nil, descriptor.TransferID, "fixture", json.RawMessage(`{"account":"other"}`), func(context.Context, io.Reader) (ConsumeOutcome, error) { called = true; return ConsumeSucceeded, nil })
	if err == nil || called {
		t.Fatal("wrong context consumed upload")
	}
	r.Authorize = func(context.Context, any, *OperationBinding) (Access, error) {
		foreign := access
		foreign.Session = "other"
		return foreign, nil
	}
	args, _ := json.Marshal(map[string]string{"transfer_id": descriptor.TransferID})
	if _, err := r.Call(context.Background(), nil, "files_transfer_status", args); err == nil {
		t.Fatal("foreign lifecycle call accepted")
	}
}
func TestMCPReadOnlyOwnDownloadCleanup(t *testing.T) {
	r, _ := fixtureRegistration(t)
	r.Access = "read"
	r.Upload = false
	if capability := r.Capability(); capability.Upload || capability.Tools.PrepareUpload != "" {
		t.Fatal("readonly advertises upload")
	}
	for _, tool := range r.Tools() {
		if tool.Name == "files_prepare_upload" {
			t.Fatal("readonly lists prepare upload")
		}
	}
	if _, err := r.Call(context.Background(), nil, "files_prepare_upload", json.RawMessage(`{}`)); err == nil {
		t.Fatal("readonly prepares upload")
	}
	d, err := r.PrepareDownload(context.Background(), nil, "fixture", json.RawMessage(`{"account":"canonical"}`), "fixture.bin", ContentType, func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("abc")), nil })
	if err != nil {
		t.Fatal(err)
	}
	// Release while preparing is valid and must not resurrect a producer.
	args, _ := json.Marshal(map[string]string{"transfer_id": d.TransferID})
	if _, err := r.Call(context.Background(), nil, "files_release_transfer", args); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Millisecond)
	result, err := r.Call(context.Background(), nil, "files_transfer_status", args)
	if err != nil || result.(Descriptor).Status != "released" {
		t.Fatal("readonly cleanup failed", err)
	}
}
func TestMCPStrictOperationContextAndFreshAuthorization(t *testing.T) {
	r, _ := fixtureRegistration(t)
	calls := 0
	r.Authorize = func(context.Context, any, *OperationBinding) (Access, error) {
		calls++
		return Access{}, failure("permission_denied")
	}
	input := PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{"account": json.RawMessage(`"canonical"`)}, Filename: "fixture.bin", MIMEType: ContentType, SizeBytes: 0, SHA256: Digest(nil)}
	raw, _ := json.Marshal(input)
	if _, err := r.Call(context.Background(), nil, "files_prepare_upload", raw); err == nil || calls != 1 {
		t.Fatal("denial skipped")
	}
	input.Context["unknown"] = json.RawMessage(`true`)
	raw, _ = json.Marshal(input)
	if _, err := r.Call(context.Background(), nil, "files_prepare_upload", raw); err == nil || calls != 1 {
		t.Fatal("unknown context field accepted")
	}
	input.Operation = "unknown"
	raw, _ = json.Marshal(input)
	if _, err := r.Call(context.Background(), nil, "files_prepare_upload", raw); err == nil {
		t.Fatal("unknown operation accepted")
	}
}
