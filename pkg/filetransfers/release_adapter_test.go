package filetransfers_test

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	ft "github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

// The client's release reaches the real SDK adapters: a ready download is
// released through files_release_transfer on the resource's MCP endpoint.
func TestResourceReleaserAgainstActualSDKs(t *testing.T) {
	for _, framework := range []string{"mcp-go-v1.3.0", "go-sdk-v1.8.0"} {
		for _, protocol := range []string{"2026-07-28", "2025-11-25"} {
			t.Run(framework+"/"+protocol, func(t *testing.T) {
				registration, _, _ := adapterRegistration(t, false)
				server := httptest.NewTLSServer(newAdapterHandler(t, framework, registration))
				defer server.Close()
				access := ft.Access{AgentID: "synthetic-agent", Session: "synthetic-session", GrantDeadline: time.Now().Add(time.Hour)}
				binding := ft.OperationBinding{Operation: "fixture.import", Context: []byte(`{"account":"fixture"}`), Authorization: []byte(`{"type":"fixture.access"}`), MaxFileBytes: 1024}
				descriptor, err := registration.Store.PrepareDownload(t.Context(), access, binding, "x.bin", ft.ContentType, func(context.Context) (io.ReadCloser, error) {
					return io.NopCloser(bytes.NewReader([]byte("abc"))), nil
				})
				if err != nil {
					t.Fatal(err)
				}
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
					current, err := registration.Store.Status(access, descriptor.TransferID)
					if err != nil || current.Status != "preparing" || time.Now().After(deadline) {
						break
					}
				}
				releaser := &ft.ResourceReleaser{Endpoint: server.URL, Protocol: protocol, HTTP: server.Client(),
					Attest: func(context.Context, string, string) (string, error) { return "synthetic-adapter-attestation", nil }}
				if err := releaser.Release(t.Context(), descriptor.TransferID); err != nil {
					t.Fatal(err)
				}
				current, err := registration.Store.Status(access, descriptor.TransferID)
				if err != nil || current.Status != "released" {
					t.Fatalf("status %s err %v", current.Status, err)
				}
			})
		}
	}
}
