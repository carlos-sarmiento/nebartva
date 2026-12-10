package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
)

func TestTransferFlagsFailBeforeNetwork(t *testing.T) {
	size := int64(0)
	digest := filetransfers.Digest(nil)
	d := filetransfers.Descriptor{TransferID: "00112233-4455-6677-8899-aabbccddeeff", ServiceID: "fixture", Direction: "download", Status: "ready", Filename: "fixture.bin", MIMEType: filetransfers.ContentType, SizeBytes: &size, SHA256: &digest, ExpiresAt: time.Now().Add(30 * time.Minute).Unix(), URL: "https://files.example.test/mcp/transfers/00112233-4455-6677-8899-aabbccddeeff/content", ChunkSizeBytes: filetransfers.ChunkSize}
	raw, _ := json.Marshal(d)
	path := filepath.Join(t.TempDir(), "metadata.json")
	_ = os.WriteFile(path, raw, 0600)
	for _, args := range [][]string{
		{}, {"--metadata", path, "--file", "destination"},
		{"--metadata", path, "--file", "destination", "--auth", "invalid"},
		{"--metadata", path, "--file", "destination", "--service", "fixture", "--origin", "https://untrusted.test"},
		{"--metadata", path, "--file", "destination", "--service", "fixture", "--origin", "https://files.example.test", "--server", "fixture"},
		{"--metadata", path, "--file", "destination", "--auth", "ilekun", "--ilekun-url", "https://ilekun.example.test/mcp", "--server", "fixture"},
		{"--metadata", path, "--file", "destination", "--service", "fixture", "--origin", "https://files.example.test", "--mcp-path", "mcp"},
		{"--metadata", path, "--file", "destination", "--service", "fixture", "--origin", "https://files.example.test", "--mcp-path", "/mcp?x=1"},
	} {
		var output bytes.Buffer
		if err := runTransfer("download", args, &output); err == nil {
			t.Errorf("accepted invalid configuration %v", args)
		}
		if output.Len() > 0 {
			t.Fatal("failed transfer emitted success")
		}
	}
}

func TestUploadRefusesDownloadOnlyFlags(t *testing.T) {
	for _, flag := range []string{"--keep", "--overwrite"} {
		var output bytes.Buffer
		if err := runTransfer("upload", []string{"--metadata", "m.json", "--file", "f", flag}, &output); err == nil || output.Len() > 0 {
			t.Errorf("upload accepted %s", flag)
		}
	}
}
