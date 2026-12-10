package serviceclient

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestNotifyRevocationContract(t *testing.T) {
	callbackToken := "callback-token-with-at-least-thirty-two-bytes"
	status := atomic.Int32{}
	status.Store(http.StatusNoContent)
	calls := atomic.Int32{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		calls.Add(1)
		if request.Method != http.MethodPost || request.URL.Path != "/.well-known/nebartva/revocations" || request.URL.RawQuery != "" || request.Header.Get("Authorization") != "Bearer "+callbackToken || request.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected push: %s %s", request.Method, request.URL.Path)
		}
		body, _ := io.ReadAll(request.Body)
		decoder := json.NewDecoder(strings.NewReader(string(body)))
		decoder.DisallowUnknownFields()
		var notification domain.GrantRevocationNotification
		if err := decoder.Decode(&notification); err != nil || notification != (domain.GrantRevocationNotification{GrantID: "grant-1", RevokedAt: 1_787_880_000, Reason: "compromised"}) {
			t.Errorf("push body=%s err=%v", body, err)
		}
		if status.Load() == http.StatusFound {
			http.Redirect(response, request, "https://elsewhere.test/", http.StatusFound)
			return
		}
		response.WriteHeader(int(status.Load()))
	}))
	defer server.Close()
	cfg := &config.Config{Services: []config.ServiceConfig{
		{ID: "canary", CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)},
		{ID: "quiet", CallbackOrigin: server.URL, ValidationCallbackToken: config.Secret(callbackToken)},
		{ID: "plaintext", CallbackOrigin: "http://insecure.test", ValidationCallbackToken: config.Secret(callbackToken)},
		{ID: "pathful", CallbackOrigin: server.URL + "/custom", ValidationCallbackToken: config.Secret(callbackToken)},
	}}
	client := New(cfg)
	// Keep the production redirect policy; only trust the test certificate.
	client.http.Transport = server.Client().Transport
	notification := domain.GrantRevocationNotification{GrantID: "grant-1", RevokedAt: 1_787_880_000, Reason: "compromised"}
	if err := client.NotifyRevocation(t.Context(), "canary", notification); err != nil {
		t.Fatalf("2xx push failed: %v", err)
	}
	for _, code := range []int{http.StatusInternalServerError, http.StatusUnauthorized, http.StatusFound} {
		status.Store(int32(code))
		if err := client.NotifyRevocation(t.Context(), "canary", notification); !errors.Is(err, ErrRevocationUndelivered) {
			t.Fatalf("status %d err=%v", code, err)
		}
	}
	if calls.Load() != 4 {
		t.Fatalf("calls=%d (redirect followed or push skipped)", calls.Load())
	}
	// Every service is pushed at its derived well-known path; there is no
	// opt-out and no per-service URL.
	status.Store(http.StatusOK)
	if err := client.NotifyRevocation(t.Context(), "quiet", notification); err != nil {
		t.Fatalf("service without custom settings was not pushed: %v", err)
	}
	if calls.Load() != 5 {
		t.Fatalf("calls=%d after pushing every service", calls.Load())
	}
	for _, service := range []string{"plaintext", "pathful", "unknown"} {
		if err := client.NotifyRevocation(t.Context(), service, notification); !errors.Is(err, ErrRevocationUndelivered) {
			t.Fatalf("%s err=%v", service, err)
		}
	}
	client.ResolveMaterial = func(context.Context, string) (config.ServiceConfig, error) {
		return config.ServiceConfig{}, errors.New("unavailable")
	}
	if err := client.NotifyRevocation(t.Context(), "canary", notification); !errors.Is(err, ErrRevocationUndelivered) {
		t.Fatalf("unresolvable material err=%v", err)
	}
	if calls.Load() != 5 {
		t.Fatalf("invalid or unknown services were called: %d", calls.Load())
	}
}
