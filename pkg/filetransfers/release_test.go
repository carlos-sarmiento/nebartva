package filetransfers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// A download releases its transfer only after the verified file is
// published; a release failure never fails the download, and a failed
// download keeps its transfer.
func TestDownloadReleasesAfterVerifiedPublication(t *testing.T) {
	transport, d, _ := transportFixture(t, []byte("abc"))
	d.Direction = "download"
	d.Status = "ready"
	var released []string
	transport.Release = func(_ context.Context, id string) error {
		released = append(released, id)
		return nil
	}
	dir := t.TempDir()
	result, err := transport.DownloadFile(context.Background(), *d, filepath.Join(dir, "ok"), DownloadOptions{})
	if err != nil || !result.Released || result.ReleaseError != nil || len(released) != 1 || released[0] != d.TransferID {
		t.Fatalf("result=%+v err=%v released=%v", result, err, released)
	}
	transport.Release = func(context.Context, string) error { return errors.New("release refused") }
	result, err = transport.DownloadFile(context.Background(), *d, filepath.Join(dir, "release-fails"), DownloadOptions{})
	if err != nil || result.Released || result.ReleaseError == nil {
		t.Fatalf("a release failure must not fail the download: result=%+v err=%v", result, err)
	}
	if data, _ := os.ReadFile(filepath.Join(dir, "release-fails")); string(data) != "abc" {
		t.Fatal("download not published")
	}
	released = nil
	transport.Release = func(_ context.Context, id string) error { released = append(released, id); return nil }
	bad := Digest([]byte("xyz"))
	mismatched := *d
	mismatched.SHA256 = &bad
	if _, err := transport.DownloadFile(context.Background(), mismatched, filepath.Join(dir, "bad"), DownloadOptions{}); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	if len(released) != 0 {
		t.Fatal("a failed download released its transfer")
	}
}

// ResourceReleaser calls files_release_transfer on the resource's MCP
// endpoint, with a fresh attestation over each exact JSON body, in both
// protocol eras.
func TestResourceReleaserCallsTheLifecycleTool(t *testing.T) {
	for _, protocol := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(protocol, func(t *testing.T) {
			var mu sync.Mutex
			var methods []string
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				body, _ := io.ReadAll(r.Body)
				if r.URL.Path != "/mcp" || r.Header.Get("Nebartva-Request") != "attested:"+Digest(body) || r.Header.Get("Authorization") != "" || r.Header.Get("Content-Type") != "application/json" {
					t.Errorf("unexpected request %s %q", r.URL.Path, r.Header.Get("Nebartva-Request"))
					w.WriteHeader(401)
					return
				}
				var call struct {
					ID     int64  `json:"id"`
					Method string `json:"method"`
					Params struct {
						Name      string            `json:"name"`
						Arguments map[string]string `json:"arguments"`
					} `json:"params"`
				}
				_ = json.Unmarshal(body, &call)
				methods = append(methods, call.Method)
				w.Header().Set("Content-Type", "application/json")
				switch call.Method {
				case "initialize":
					w.Header().Set("Mcp-Session-Id", "session-1")
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": map[string]any{"protocolVersion": protocol}})
				case "notifications/initialized":
					w.WriteHeader(202)
				case "tools/call":
					if call.Params.Name != "files_release_transfer" || call.Params.Arguments["transfer_id"] != "00112233-4455-6677-8899-aabbccddeeff" {
						t.Errorf("unexpected call %+v", call.Params)
					}
					if protocol != "2026-07-28" && r.Header.Get("Mcp-Session-Id") != "session-1" {
						t.Error("legacy call without its session")
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": map[string]any{"structuredContent": map[string]bool{"released": true}, "content": []any{}}})
				}
			}))
			defer server.Close()
			releaser := &ResourceReleaser{Endpoint: server.URL + "/mcp", Protocol: protocol, HTTP: server.Client(),
				Attest: func(_ context.Context, pathQuery, digest string) (string, error) {
					if pathQuery != "/mcp" {
						t.Errorf("attested %s", pathQuery)
					}
					return "attested:" + digest, nil
				}}
			if err := releaser.Release(context.Background(), "00112233-4455-6677-8899-aabbccddeeff"); err != nil {
				t.Fatal(err)
			}
			want := "tools/call"
			if protocol != "2026-07-28" {
				want = "initialize,notifications/initialized,tools/call"
			}
			if strings.Join(methods, ",") != want {
				t.Fatalf("methods %v", methods)
			}
			if !strings.Contains(releaser.String(), "REDACTED") {
				t.Fatal("releaser is not redacted")
			}
		})
	}
}

// A tool error or a refused answer is a release failure.
func TestResourceReleaserRefusals(t *testing.T) {
	for name, result := range map[string]any{
		"tool-error":   map[string]any{"isError": true, "structuredContent": map[string]any{"error": map[string]any{"code": "not_found"}}},
		"not-released": map[string]any{"structuredContent": map[string]bool{"released": false}},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var call struct {
					ID int64 `json:"id"`
				}
				_ = json.NewDecoder(r.Body).Decode(&call)
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": result})
			}))
			defer server.Close()
			releaser := &ResourceReleaser{Endpoint: server.URL + "/mcp", HTTP: server.Client(), Attest: func(context.Context, string, string) (string, error) { return "a", nil }}
			if releaser.Release(context.Background(), "00112233-4455-6677-8899-aabbccddeeff") == nil {
				t.Fatal("refusal accepted")
			}
		})
	}
}

// In Ilekun mode the release goes to the gateway's rewritten tool with the
// bearer, never to the resource origin.
func TestIlekunSignerReleasesThroughTheGateway(t *testing.T) {
	var name, id string
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var call struct {
			ID     int64 `json:"id"`
			Params struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&call)
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.Header.Get("Nebartva-Request") != "" {
			t.Error("gateway call without the bearer")
		}
		name, id = call.Params.Name, call.Params.Arguments["transfer_id"]
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": call.ID, "result": map[string]any{"structuredContent": map[string]bool{"released": true}}})
	}))
	defer gateway.Close()
	signer := &IlekunSigner{Endpoint: gateway.URL + "/mcp", TokenFile: credential(t), HTTP: gateway.Client()}
	if err := signer.Release(context.Background(), "docs__files_release_transfer", "00112233-4455-6677-8899-aabbccddeeff"); err != nil {
		t.Fatal(err)
	}
	if name != "docs__files_release_transfer" || id != "00112233-4455-6677-8899-aabbccddeeff" {
		t.Fatalf("called %s(%s)", name, id)
	}
}
