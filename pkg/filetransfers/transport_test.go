package filetransfers

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func transportFixture(t *testing.T, data []byte) (*Transport, *Descriptor, *[]SignRequest) {
	t.Helper()
	size := int64(len(data))
	digest := Digest(data)
	d := &Descriptor{TransferID: "00112233-4455-6677-8899-aabbccddeeff", ServiceID: "synthetic-files", Direction: "upload", Status: "reserved", Filename: "fixture.bin", MIMEType: ContentType, SizeBytes: &size, SHA256: &digest, ExpiresAt: time.Now().Add(30 * time.Minute).Unix(), ChunkSizeBytes: ChunkSize}
	signed := []SignRequest{}
	var mu sync.Mutex
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("Nebartva-Request") != "synthetic-attestation" {
			t.Error("missing attestation")
			w.WriteHeader(401)
			return
		}
		route, err := ParseRoute(r.Method, r.URL.RequestURI())
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		if r.Method == "GET" {
			body := data
			if route.Interval {
				body = body[route.Offset : route.Offset+route.Length]
			}
			_, _ = w.Write(body)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		expected := data
		if route.Kind == "chunk" {
			start := route.ChunkIndex * ChunkSize
			expected = data[start:min(start+ChunkSize, int64(len(data)))]
		}
		if route.Kind == "complete" {
			expected = nil
		}
		if string(body) != string(expected) {
			t.Error("body differs from reserved bytes")
		}
		latest := signed[len(signed)-1]
		if latest.BodySHA256 != Digest(body) {
			t.Error("signed digest differs from actual request")
		}
		response := *d
		if route.Kind != "chunk" {
			response.Status = "ready"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(response)
	}))
	t.Cleanup(server.Close)
	d.URL = server.URL + "/mcp/transfers/" + d.TransferID + "/content"
	transport := &Transport{Origin: server.URL, Server: "fixture", HTTP: server.Client()}
	transport.Sign = func(_ context.Context, req SignRequest) (SignResponse, error) {
		mu.Lock()
		signed = append(signed, req)
		mu.Unlock()
		return SignResponse{URL: server.URL + req.PathQuery, HeaderName: "Nebartva-Request", Attestation: "synthetic-attestation", ExpiresAt: time.Now().Add(30 * time.Second).Unix()}, nil
	}
	return transport, d, &signed
}
func TestTransportTLSRoundtrip(t *testing.T) {
	for _, size := range []int{0, 1, int(ChunkSize), int(ChunkSize) + 1} {
		t.Run(stringSize(size), func(t *testing.T) {
			data := make([]byte, size)
			for i := range data {
				data[i] = byte(i)
			}
			transport, d, signed := transportFixture(t, data)
			dir := t.TempDir()
			source := filepath.Join(dir, "source")
			if err := os.WriteFile(source, data, 0600); err != nil {
				t.Fatal(err)
			}
			result, err := transport.Upload(context.Background(), *d, source)
			if err != nil || result.Status != "ready" {
				t.Fatalf("upload: %v", err)
			}
			if size > int(ChunkSize) && len(*signed) != 3 {
				t.Fatal("chunk upload did not sign 2 chunks and completion")
			}
			d.Direction = "download"
			d.Status = "ready"
			destination := filepath.Join(dir, "download")
			if err := transport.Download(context.Background(), *d, destination, DownloadOptions{}); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(destination)
			if err != nil || string(got) != string(data) {
				t.Fatal("download differed")
			}
			if err := transport.Download(context.Background(), *d, destination, DownloadOptions{}); err == nil {
				t.Fatal("overwrote existing destination")
			}
			if err := transport.Download(context.Background(), *d, destination, DownloadOptions{Overwrite: true}); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func stringSize(size int) string {
	switch size {
	case 0:
		return "empty"
	case 1:
		return "one"
	case int(ChunkSize):
		return "chunk-boundary"
	default:
		return "multi-chunk"
	}
}
func TestDownloadIntegrityAndOrigin(t *testing.T) {
	transport, d, signed := transportFixture(t, []byte("abc"))
	d.Direction = "download"
	d.Status = "ready"
	bad := Digest([]byte("xyz"))
	d.SHA256 = &bad
	destination := filepath.Join(t.TempDir(), "destination")
	if err := transport.Download(context.Background(), *d, destination, DownloadOptions{}); err == nil {
		t.Fatal("digest mismatch accepted")
	}
	if _, err := os.Stat(destination); !os.IsNotExist(err) {
		t.Fatal("mismatched file published")
	}
	before := len(*signed)
	d.URL = "https://untrusted.example/mcp/transfers/" + d.TransferID + "/content"
	if err := transport.Download(context.Background(), *d, destination, DownloadOptions{}); err == nil {
		t.Fatal("untrusted origin accepted")
	}
	if len(*signed) != before {
		t.Fatal("signed untrusted origin")
	}
}
func TestUploadSnapshotAndMismatch(t *testing.T) {
	transport, d, _ := transportFixture(t, []byte("abc"))
	source := filepath.Join(t.TempDir(), "source")
	_ = os.WriteFile(source, []byte("xyz"), 0600)
	if _, err := transport.Upload(context.Background(), *d, source); err == nil {
		t.Fatal("wrong source uploaded")
	}
	_ = os.WriteFile(source, []byte("abc"), 0600)
	sign := transport.Sign
	transport.Sign = func(ctx context.Context, req SignRequest) (SignResponse, error) {
		_ = os.WriteFile(source, []byte("changed source"), 0600)
		return sign(ctx, req)
	}
	if _, err := transport.Upload(context.Background(), *d, source); err != nil {
		t.Fatal("immutable snapshot changed:", err)
	}
}
func TestDownloadResumeAndRedirect(t *testing.T) {
	data := []byte("abcdef")
	transport, d, _ := transportFixture(t, data)
	d.Direction = "download"
	d.Status = "ready"
	dir := t.TempDir()
	partial := filepath.Join(dir, "partial")
	_ = os.WriteFile(partial, data[:2], 0600)
	if err := transport.Download(context.Background(), *d, filepath.Join(dir, "result"), DownloadOptions{ResumeFrom: partial}); err != nil {
		t.Fatal(err)
	}
	// A credential-bearing transfer must never follow a redirect, even when a
	// caller supplies an HTTP client with permissive redirect settings.
	count := 0
	trap := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { count++; w.WriteHeader(200) }))
	defer trap.Close()
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, trap.URL, 302) }))
	defer redirect.Close()
	transport.Origin = redirect.URL
	d.URL = redirect.URL + "/mcp/transfers/" + d.TransferID + "/content"
	transport.HTTP = redirect.Client()
	transport.Sign = func(_ context.Context, s SignRequest) (SignResponse, error) {
		return SignResponse{URL: redirect.URL + s.PathQuery, HeaderName: "Nebartva-Request", Attestation: "synthetic", ExpiresAt: time.Now().Add(30 * time.Second).Unix()}, nil
	}
	err := transport.Download(context.Background(), *d, filepath.Join(dir, "redirect"), DownloadOptions{})
	if err == nil || !strings.Contains(err.Error(), "302") {
		t.Fatal("redirect accepted", err)
	}
	if count != 0 {
		t.Fatal("credentials redirected")
	}
}
