package filetransfers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
)

// ReadCredentialFile reads a private, owned, nonsymlink credential file. The
// credential is never accepted in a CLI argument or returned in an error.
func ReadCredentialFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return "", fmt.Errorf("credential file must be private, owned, regular and mode 0600")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Getuid()) {
		return "", fmt.Errorf("credential file has wrong owner")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("cannot open credential file")
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(info, actual) || actual.Mode().Perm() != 0600 {
		return "", fmt.Errorf("credential file changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(data) > 16384 {
		return "", fmt.Errorf("credential file invalid")
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", fmt.Errorf("credential file empty")
	}
	for _, r := range token {
		if r < 33 || r > 126 {
			return "", fmt.Errorf("credential file invalid")
		}
	}
	return token, nil
}

// IlekunSigner talks only to the configured gateway. The bearer never goes to
// a resource origin. Requests are serialized to preserve legacy MCP sessions.
type IlekunSigner struct {
	Endpoint  string
	TokenFile string
	Protocol  string // 2026-07-28 or a legacy initialization protocol
	HTTP      *http.Client
	mu        sync.Mutex
	client    *mcpClient
}

func (*IlekunSigner) String() string   { return "[REDACTED Ilekun transfer signer]" }
func (*IlekunSigner) GoString() string { return "[REDACTED Ilekun transfer signer]" }

func (s *IlekunSigner) mcp() *mcpClient {
	if s.client == nil {
		s.client = &mcpClient{endpoint: s.Endpoint, protocol: s.Protocol, http: s.HTTP, peer: "Ilekun",
			authorize: func(_ context.Context, req *http.Request, _ []byte) error {
				token, err := ReadCredentialFile(s.TokenFile)
				if err != nil {
					return err
				}
				req.Header.Set("Authorization", "Bearer "+token)
				return nil
			}}
	}
	return s.client
}

// mcpClient is a minimal MCP client for one endpoint: the Ilekun gateway
// (bearer) or a resource service (a fresh request attestation per request).
// It speaks protocol 2026-07-28 or a legacy initialization protocol.
type mcpClient struct {
	endpoint    string
	protocol    string
	http        *http.Client
	peer        string
	authorize   func(context.Context, *http.Request, []byte) error
	session     string
	nextID      int64
	initialized bool
}

func (s *mcpClient) rpc(ctx context.Context, method string, params any, notification bool) (json.RawMessage, error) {
	endpoint, err := url.Parse(s.endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.ForceQuery || endpoint.Fragment != "" {
		return nil, ErrInvalid
	}
	protocol := s.protocol
	if protocol == "" {
		protocol = "2026-07-28"
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, ErrInvalid
	}
	var parameters map[string]json.RawMessage
	if json.Unmarshal(rawParams, &parameters) != nil || parameters == nil {
		return nil, ErrInvalid
	}
	if protocol == "2026-07-28" {
		metadata, err := json.Marshal(map[string]any{
			"io.modelcontextprotocol/protocolVersion":    protocol,
			"io.modelcontextprotocol/clientInfo":         map[string]string{"name": "nebartva-http", "version": "1"},
			"io.modelcontextprotocol/clientCapabilities": map[string]any{"extensions": map[string]any{ExtensionID: map[string]any{}}},
		})
		if err != nil {
			return nil, ErrInvalid
		}
		parameters["_meta"] = metadata
	}
	request := map[string]any{"jsonrpc": "2.0", "method": method, "params": parameters}
	s.nextID++
	id := s.nextID
	if !notification {
		request["id"] = id
	}
	body, err := json.Marshal(request)
	if err != nil {
		return nil, ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, "POST", s.endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", protocol)
	if protocol == "2026-07-28" {
		req.Header.Set("Mcp-Method", method)
		if method == "tools/call" {
			var name string
			if json.Unmarshal(parameters["name"], &name) != nil || !validString(name) {
				return nil, ErrInvalid
			}
			req.Header.Set("Mcp-Name", name)
		}
	}
	if s.session != "" {
		req.Header.Set("Mcp-Session-Id", s.session)
	}
	if err := s.authorize(ctx, req, body); err != nil {
		return nil, err
	}
	hc := http.Client{}
	if s.http != nil {
		hc = *s.http
	}
	// Agent requests must never acquire ambient browser cookies.
	hc.Jar = nil
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s request failed", s.peer)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("%s returned HTTP %d", s.peer, resp.StatusCode)
	}
	if session := resp.Header.Get("Mcp-Session-Id"); session != "" {
		if !validString(session) || len(session) > 512 {
			return nil, ErrInvalid
		}
		s.session = session
	}
	if notification {
		return nil, nil
	}
	data, err := readGatewayResponse(resp.Body, resp.Header.Get("Content-Type"), id)
	if err != nil {
		return nil, err
	}
	var envelope struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      int64           `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   json.RawMessage `json:"error"`
	}
	// JSON-RPC envelopes may carry extension metadata; never log their payload.
	if json.Unmarshal(data, &envelope) != nil || envelope.JSONRPC != "2.0" || envelope.ID != id || len(envelope.Error) > 0 || len(envelope.Result) == 0 {
		return nil, fmt.Errorf("%s MCP call rejected", s.peer)
	}
	return envelope.Result, nil
}

// readGatewayResponse stops at the matching SSE event rather than waiting for
// an event stream to close. Both JSON and SSE responses are bounded to 1 MiB.
func readGatewayResponse(body io.Reader, contentType string, id int64) ([]byte, error) {
	if !strings.HasPrefix(contentType, "text/event-stream") {
		data, err := io.ReadAll(io.LimitReader(body, 1024*1024+1))
		if err != nil || len(data) > 1024*1024 {
			return nil, fmt.Errorf("invalid Ilekun response")
		}
		return data, nil
	}
	scan := bufio.NewScanner(io.LimitReader(body, 1024*1024+1))
	scan.Buffer(make([]byte, 4096), 1024*1024)
	var event strings.Builder
	var consumed int
	matching := func() []byte {
		if event.Len() == 0 {
			return nil
		}
		raw := []byte(strings.TrimSuffix(event.String(), "\n"))
		event.Reset()
		var header struct {
			ID int64 `json:"id"`
		}
		if json.Unmarshal(raw, &header) == nil && header.ID == id {
			return raw
		}
		return nil
	}
	for scan.Scan() {
		line := scan.Text()
		consumed += len(line) + 1
		if consumed > 1024*1024 {
			return nil, fmt.Errorf("invalid Ilekun event response")
		}
		if line == "" {
			if raw := matching(); raw != nil {
				return raw, nil
			}
		} else if strings.HasPrefix(line, "data:") {
			event.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			event.WriteByte('\n')
		}
	}
	if scan.Err() == nil {
		if raw := matching(); raw != nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("invalid Ilekun event response")
}

func (s *mcpClient) initialize(ctx context.Context) error {
	if s.initialized {
		return nil
	}
	protocol := s.protocol
	if protocol == "" {
		protocol = "2026-07-28"
	}
	if protocol != "2026-07-28" {
		if protocol != "2025-03-26" && protocol != "2025-06-18" && protocol != "2025-11-25" {
			return ErrInvalid
		}
		raw, err := s.rpc(ctx, "initialize", map[string]any{"protocolVersion": protocol, "capabilities": map[string]any{}, "clientInfo": map[string]string{"name": "nebartva-http", "version": "1"}}, false)
		if err != nil {
			return err
		}
		var result struct {
			Protocol string `json:"protocolVersion"`
		}
		if json.Unmarshal(raw, &result) != nil || result.Protocol != protocol {
			return fmt.Errorf("%s MCP protocol mismatch", s.peer)
		}
		if _, err := s.rpc(ctx, "notifications/initialized", map[string]any{}, true); err != nil {
			return err
		}
	}
	s.initialized = true
	return nil
}
func (s *mcpClient) tool(ctx context.Context, name string, args any) (json.RawMessage, error) {
	if err := s.initialize(ctx); err != nil {
		return nil, err
	}
	raw, err := s.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, false)
	if err != nil {
		return nil, err
	}
	var result struct {
		IsError    bool            `json:"isError"`
		Structured json.RawMessage `json:"structuredContent"`
		Content    []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if json.Unmarshal(raw, &result) != nil || result.IsError {
		return nil, fmt.Errorf("%s transfer tool rejected", s.peer)
	}
	if len(result.Structured) > 0 && string(result.Structured) != "null" {
		return result.Structured, nil
	}
	if len(result.Content) == 1 && result.Content[0].Type == "text" {
		return []byte(result.Content[0].Text), nil
	}
	return nil, fmt.Errorf("invalid %s transfer tool response", s.peer)
}
func (s *IlekunSigner) Services(ctx context.Context) (FileServices, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := s.mcp().tool(ctx, "ilekun__file_services", struct{}{})
	if err != nil {
		return FileServices{}, err
	}
	return ParseFileServices(raw)
}
func (s *IlekunSigner) Sign(ctx context.Context, request SignRequest) (SignResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := request.Validate("read_write"); err != nil {
		return SignResponse{}, err
	}
	raw, err := s.mcp().tool(ctx, "ilekun__sign_http_request", request)
	if err != nil {
		return SignResponse{}, err
	}
	var result SignResponse
	if ValidateWire("sign-response", raw) != nil || DecodeStrict(raw, &result) != nil {
		return result, fmt.Errorf("invalid Ilekun signing response")
	}
	return result, nil
}

// Release releases an owned transfer through the gateway's rewritten
// lifecycle tool (the assigned service's capabilities name it, for example
// alias__files_release_transfer).
func (s *IlekunSigner) Release(ctx context.Context, tool, transferID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return releaseThrough(ctx, s.mcp(), tool, transferID)
}

// releaseThrough calls a files_release_transfer tool and checks its answer.
func releaseThrough(ctx context.Context, client *mcpClient, tool, transferID string) error {
	if !validString(tool) || !uuidPattern.MatchString(transferID) {
		return ErrInvalid
	}
	raw, err := client.tool(ctx, tool, map[string]string{"transfer_id": transferID})
	if err != nil {
		return err
	}
	var result struct {
		Released bool `json:"released"`
	}
	if json.Unmarshal(raw, &result) != nil || !result.Released {
		return fmt.Errorf("%s did not release the transfer", client.peer)
	}
	return nil
}

// ResourceReleaser releases owned transfers by calling the resource
// service's own MCP endpoint (local signing mode). Every request carries a
// fresh request attestation from Attest over the exact JSON body; no bearer
// or session assertion is sent.
type ResourceReleaser struct {
	Endpoint string // the resource's MCP endpoint, on its trusted origin
	Protocol string // 2026-07-28 or a legacy initialization protocol
	HTTP     *http.Client
	// Attest returns the Nebartva-Request value for POST pathQuery with a
	// JSON body whose canonical SHA-256 is bodySHA256.
	Attest func(ctx context.Context, pathQuery, bodySHA256 string) (string, error)
	mu     sync.Mutex
	client *mcpClient
}

func (*ResourceReleaser) String() string   { return "[REDACTED resource transfer releaser]" }
func (*ResourceReleaser) GoString() string { return "[REDACTED resource transfer releaser]" }

// Release calls files_release_transfer for transferID.
func (r *ResourceReleaser) Release(ctx context.Context, transferID string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Attest == nil {
		return ErrInvalid
	}
	if r.client == nil {
		r.client = &mcpClient{endpoint: r.Endpoint, protocol: r.Protocol, http: r.HTTP, peer: "resource",
			authorize: func(ctx context.Context, req *http.Request, body []byte) error {
				attestation, err := r.Attest(ctx, req.URL.RequestURI(), Digest(body))
				if err != nil {
					return err
				}
				req.Header.Set("Nebartva-Request", attestation)
				return nil
			}}
	}
	return releaseThrough(ctx, r.client, "files_release_transfer", transferID)
}
