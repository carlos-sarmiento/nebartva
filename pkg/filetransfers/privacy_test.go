package filetransfers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTransferTransportNeverUsesAmbientCookieJar(t *testing.T) {
	data := []byte{0, 255}
	transport, d, _ := transportFixture(t, data)
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	origin, e := url.Parse(transport.Origin)
	if e != nil {
		t.Fatal(e)
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: "browser_session", Value: "must-not-leave-client"}})
	calls := 0
	upstream := transport.HTTP.Transport
	copy := *transport.HTTP
	copy.Jar = jar
	copy.Transport = inspectRoundTripper(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("Cookie") != "" {
			t.Error("ambient browser cookie reached resource transport")
		}
		return upstream.RoundTrip(r)
	})
	transport.HTTP = &copy
	source := filepath.Join(t.TempDir(), "source")
	if e = os.WriteFile(source, data, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = transport.Upload(context.Background(), *d, source); e != nil {
		t.Fatal(e)
	}
	if calls == 0 {
		t.Fatal("transport not exercised")
	}
	if len(copy.Jar.Cookies(origin)) != 1 {
		t.Fatal("caller cookie jar was mutated")
	}
}

type inspectRoundTripper func(*http.Request) (*http.Response, error)

func (f inspectRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestIlekunSignerNeverUsesAmbientCookieJar(t *testing.T) {
	calls := 0
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Cookie") != "" {
			t.Error("ambient browser cookie reached Ilekun")
		}
		if r.Header.Get("Authorization") != "Bearer synthetic-gateway-token" {
			t.Error("missing explicit gateway credential")
		}
		var request struct {
			ID int64 `json:"id"`
		}
		if e := json.NewDecoder(r.Body).Decode(&request); e != nil {
			t.Error(e)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"structuredContent": FileServices{Services: []FileService{}, Unavailable: []string{}}}})
	}))
	defer gateway.Close()
	client := gateway.Client()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	origin, e := url.Parse(gateway.URL)
	if e != nil {
		t.Fatal(e)
	}
	jar.SetCookies(origin, []*http.Cookie{{Name: "browser_session", Value: "must-not-leave-client"}})
	client.Jar = jar
	signer := IlekunSigner{Endpoint: gateway.URL + "/mcp", TokenFile: credential(t), HTTP: client}
	if _, e = signer.Services(context.Background()); e != nil {
		t.Fatal(e)
	}
	if calls != 1 {
		t.Fatalf("calls=%d", calls)
	}
}

func TestTransferTransportRedactsSignerDiagnostics(t *testing.T) {
	transport, d, _ := transportFixture(t, []byte{0})
	transport.Sign = func(context.Context, SignRequest) (SignResponse, error) {
		return SignResponse{}, fmt.Errorf("secret-attestation-and-token")
	}
	source := filepath.Join(t.TempDir(), "source")
	if e := os.WriteFile(source, []byte{0}, 0600); e != nil {
		t.Fatal(e)
	}
	_, e := transport.Upload(context.Background(), *d, source)
	if e == nil || strings.Contains(e.Error(), "secret") {
		t.Fatalf("unsafe signer error: %v", e)
	}
}

func TestIlekunSignerReadsMatchingSSEWithoutWaitingForEOF(t *testing.T) {
	gateway := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			ID int64 `json:"id"`
		}
		if e := json.NewDecoder(r.Body).Decode(&request); e != nil {
			t.Error(e)
			return
		}
		body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": map[string]any{"structuredContent": FileServices{Services: []FileService{}, Unavailable: []string{}}}})
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", body)
		w.(http.Flusher).Flush()
		// A real stream may stay open after a result. The client must return at the
		// matching event and close its response, rather than waiting for EOF.
		<-r.Context().Done()
	}))
	defer gateway.Close()
	signer := IlekunSigner{Endpoint: gateway.URL + "/mcp", TokenFile: credential(t), HTTP: gateway.Client()}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, e := signer.Services(ctx); e != nil {
		t.Fatal("valid SSE result was not consumed promptly", e)
	}
}
