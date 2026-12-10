package filetransfers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func credential(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte("synthetic-gateway-token\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func TestCredentialFiles(t *testing.T) {
	path := credential(t)
	if _, err := ReadCredentialFile(path); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "symlink")
	_ = os.Symlink(path, link)
	if _, err := ReadCredentialFile(link); err == nil {
		t.Fatal("symlink accepted")
	}
	_ = os.Chmod(path, 0640)
	if _, err := ReadCredentialFile(path); err == nil {
		t.Fatal("group-readable token accepted")
	}
	_ = os.Chmod(path, 0600)
	_ = os.WriteFile(path, []byte("token\r\ninjected"), 0600)
	if _, err := ReadCredentialFile(path); err == nil {
		t.Fatal("control characters accepted")
	}
}
func TestIlekunSignerTLSProtocolEras(t *testing.T) {
	for _, protocol := range []string{"2026-07-28", "2025-11-25"} {
		t.Run(protocol, func(t *testing.T) {
			initialized := protocol == "2026-07-28"
			notified := initialized
			calls := 0
			gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer synthetic-gateway-token" {
					t.Error("missing gateway token")
					w.WriteHeader(401)
					return
				}
				if r.Header.Get("MCP-Protocol-Version") != protocol {
					t.Error("wrong protocol header")
				}
				var rpc struct {
					ID     int64           `json:"id"`
					Method string          `json:"method"`
					Params json.RawMessage `json:"params"`
				}
				if json.NewDecoder(r.Body).Decode(&rpc) != nil {
					t.Fatal("bad RPC")
				}
				var result any
				switch rpc.Method {
				case "initialize":
					initialized = true
					w.Header().Set("Mcp-Session-Id", "synthetic-session")
					result = map[string]string{"protocolVersion": protocol}
				case "notifications/initialized":
					notified = true
					w.WriteHeader(202)
					return
				case "tools/call":
					if !initialized || !notified {
						t.Error("tool before handshake")
					}
					if protocol != "2026-07-28" && r.Header.Get("Mcp-Session-Id") != "synthetic-session" {
						t.Error("missing legacy session")
					}
					calls++
					var p struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					}
					_ = json.Unmarshal(rpc.Params, &p)
					var tool any
					switch p.Name {
					case "ilekun__file_services":
						tool = FileServices{Services: []FileService{{Server: "fixture", ServiceID: "synthetic-files", Origin: "https://files.example.test", Access: "read_write", Capabilities: Capability{Role: "resource", Upload: true, Download: true, Auth: "nebartva-request", ChunkSizeBytes: ChunkSize, MaxFileBytes: DefaultMaxFileBytes, Tools: Tools{PrepareUpload: "fixture__files_prepare_upload", Status: "fixture__files_transfer_status", Release: "fixture__files_release_transfer"}}}}, Unavailable: []string{}}
					case "ilekun__sign_http_request":
						var req SignRequest
						if DecodeStrict(p.Arguments, &req) != nil || req.Validate("read_write") != nil {
							t.Error("bad signing metadata")
						}
						tool = SignResponse{URL: "https://files.example.test" + req.PathQuery, HeaderName: "Nebartva-Request", Attestation: "synthetic-attestation", ExpiresAt: time.Now().Add(30 * time.Second).Unix()}
					default:
						t.Errorf("unexpected tool %s", p.Name)
					}
					result = map[string]any{"structuredContent": tool, "content": []any{}}
				default:
					t.Errorf("unexpected method %s", rpc.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result})
			}))
			defer gateway.Close()
			signer := &IlekunSigner{Endpoint: gateway.URL + "/mcp", TokenFile: credential(t), Protocol: protocol, HTTP: gateway.Client()}
			services, err := signer.Services(context.Background())
			if err != nil || len(services.Services) != 1 {
				t.Fatalf("discovery %v", err)
			}
			req := SignRequest{Server: "fixture", Method: "GET", PathQuery: "/mcp/transfers/00112233-4455-6677-8899-aabbccddeeff/content", ContentType: ContentType, BodySHA256: Digest(nil)}
			signed, err := signer.Sign(context.Background(), req)
			if err != nil || signed.Attestation != "synthetic-attestation" {
				t.Fatalf("signing %v", err)
			}
			if calls != 2 {
				t.Fatal("tools did not run")
			}
		})
	}
}
func TestIlekunSignerRejectsRedirectAndToolErrors(t *testing.T) {
	for _, status := range []int{302, 401, 403, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://untrusted.invalid")
				w.WriteHeader(status)
				_, _ = w.Write([]byte("sensitive diagnostic body"))
			}))
			defer server.Close()
			s := &IlekunSigner{Endpoint: server.URL, TokenFile: credential(t), HTTP: server.Client()}
			_, err := s.Services(context.Background())
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("did not reject safely", err)
			}
		})
	}
}
