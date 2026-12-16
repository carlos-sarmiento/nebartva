package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

// approve approves every pending Canary request through the operator API,
// the same calls the operator UI makes. It exists so the walkthrough also
// works without a browser.
func approve(out io.Writer) error {
	pool := x509.NewCertPool()
	// Every quick-start container points SSL_CERT_FILE at the dev CA.
	caPEM, err := os.ReadFile(os.Getenv("SSL_CERT_FILE"))
	if err != nil || !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("quick-start CA unavailable")
	}
	origin := "https://localhost:" + browserPort()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost", MinVersion: tls.VersionTLS13},
		},
	}
	call := func(method, path string, body, into any, csrf string) error {
		var reader io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			if err != nil {
				return err
			}
			reader = bytes.NewReader(data)
		}
		request, err := http.NewRequest(method, "https://gateway:"+listenPort+path, reader)
		if err != nil {
			return err
		}
		request.Host = "localhost:" + browserPort()
		if body != nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", origin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("X-Nebartva-CSRF", csrf)
		}
		response, err := client.Do(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		data, _ := io.ReadAll(io.LimitReader(response.Body, 4<<20))
		if response.StatusCode != http.StatusOK {
			return fmt.Errorf("%s %s: HTTP %d %s", method, path, response.StatusCode, bytes.TrimSpace(data))
		}
		return json.Unmarshal(data, into)
	}
	var snapshot struct {
		CSRF     string `json:"csrf"`
		Snapshot struct {
			Pending []struct {
				ID        string `json:"id"`
				Nonce     string `json:"decision_nonce"`
				ServiceID string `json:"service_id"`
				AgentID   string `json:"agent_id"`
				Purpose   string `json:"purpose"`
			} `json:"pending_requests"`
		} `json:"snapshot"`
	}
	if err := call(http.MethodGet, "/operator/api/snapshot", nil, &snapshot, ""); err != nil {
		return err
	}
	approved := 0
	for _, pending := range snapshot.Snapshot.Pending {
		if pending.ServiceID != "canary" {
			continue
		}
		var result map[string]any
		input := map[string]any{"request_id": pending.ID, "decision_nonce": pending.Nonce, "option_index": 0, "approve": true}
		if err := call(http.MethodPost, "/operator/api/decisions", input, &result, snapshot.CSRF); err != nil {
			return err
		}
		fmt.Fprintf(out, "approved %s for %s: %q\n", pending.ID, pending.AgentID, pending.Purpose)
		approved++
	}
	if approved == 0 {
		return errors.New("no pending Canary request; run request-grant first")
	}
	return nil
}
