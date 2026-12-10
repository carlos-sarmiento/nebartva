package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/canonicaljson"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/securefile"
	"gopkg.in/yaml.v3"
)

const configPath = "/run/nebartva-canary/config.yaml"

var fixedPayload = json.RawMessage(`{"resource":"status"}`)

type canaryConfig struct {
	ListenAddress    string            `yaml:"listen_address"`
	AuthorityURL     string            `yaml:"authority_url"`
	ServiceToken     secret            `yaml:"service_token"`
	ValidationTokens []secret          `yaml:"validation_callback_tokens"`
	Timeout          duration.Duration `yaml:"timeout"`
}

type secret string

func (secret) String() string { return "[REDACTED]" }

type canary struct {
	config     canaryConfig
	validation map[string]bool
	http       *http.Client
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(logger); err != nil {
		logger.Error("Nebartva Canary stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := loadConfig(configPath)
	if err != nil {
		return errors.New("configuration rejected")
	}
	service := &canary{config: cfg, validation: map[string]bool{}, http: &http.Client{Timeout: cfg.Timeout.Std(), CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
	for _, token := range cfg.ValidationTokens {
		service.validation[tokenHash(string(token))] = true
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(response http.ResponseWriter, _ *http.Request) {
		writeJSON(response, http.StatusOK, map[string]string{"status": "ok", "service": "nebartva-canary"})
	})
	// Nebartva derives both callbacks from this service's callback origin.
	mux.HandleFunc("POST /.well-known/nebartva/validate", service.validate)
	mux.HandleFunc("POST /.well-known/nebartva/revocations", service.revoked)
	mux.HandleFunc("POST /mcp", service.mcp)
	// A relayed attestation in Nebartva-Request may reach 32 KiB.
	server := &http.Server{Addr: cfg.ListenAddress, Handler: noStore(mux), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 * 1024}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	errorsChannel := make(chan error, 1)
	go func() {
		err := server.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		errorsChannel <- err
	}()
	logger.Info("Nebartva Canary ready", "listen_address", cfg.ListenAddress)
	select {
	case <-ctx.Done():
	case err := <-errorsChannel:
		if err != nil {
			return errors.New("HTTP listener failed")
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return server.Shutdown(shutdown)
}

func loadConfig(path string) (canaryConfig, error) {
	data, err := securefile.ReadProtected(path, 1024*1024)
	if err != nil {
		return canaryConfig{}, err
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg canaryConfig
	if err := decoder.Decode(&cfg); err != nil {
		return canaryConfig{}, err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return canaryConfig{}, errors.New("multiple YAML documents are not allowed")
	}
	parsed, err := url.Parse(cfg.AuthorityURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return canaryConfig{}, errors.New("authority URL rejected")
	}
	if cfg.ListenAddress == "" || len(cfg.ServiceToken) < 32 || len(cfg.ValidationTokens) == 0 || !timeoutWithin(cfg.Timeout, time.Second, 30*time.Second) {
		return canaryConfig{}, errors.New("configuration bounds rejected")
	}
	for _, token := range cfg.ValidationTokens {
		if len(token) < 32 {
			return canaryConfig{}, errors.New("callback credential rejected")
		}
	}
	return cfg, nil
}

// revoked acknowledges Nebartva's revocation push. This service keeps no grant
// state, so an authenticated push needs no further action.
func (c *canary) revoked(response http.ResponseWriter, request *http.Request) {
	token, ok := bearer(request.Header.Get("Authorization"))
	if !ok || !c.validation[tokenHash(token)] {
		writeError(response, http.StatusUnauthorized, "callback_token_invalid")
		return
	}
	response.WriteHeader(http.StatusNoContent)
}

func (c *canary) validate(response http.ResponseWriter, request *http.Request) {
	token, ok := bearer(request.Header.Get("Authorization"))
	if !ok || !c.validation[tokenHash(token)] {
		writeError(response, http.StatusUnauthorized, "callback_token_invalid")
		return
	}
	var input domain.ValidationRequest
	if decodeJSON(request, &input, 64*1024) != nil {
		writeError(response, http.StatusBadRequest, "validation_invalid")
		return
	}
	payload, err := canonicaljson.Canonicalize(input.Payload, 16*1024, 16)
	if err != nil || input.Type != "canary.read" || string(payload) != string(fixedPayload) || input.Requested.Scope != domain.ScopeAgent || input.Requested.Validate() != nil {
		writeJSON(response, http.StatusOK, domain.ValidationResponse{Valid: false})
		return
	}
	options := []domain.Option{}
	standing := domain.Option{Label: "Standing agent access", Scope: domain.ScopeAgent, Standing: true}
	oneHour := int64(3600)
	sixHours := int64(21600)
	if input.Requested.Standing {
		options = append(options, domain.Option{Label: "1 hour", Scope: domain.ScopeAgent, TTLSeconds: &oneHour}, domain.Option{Label: "6 hours", Scope: domain.ScopeAgent, TTLSeconds: &sixHours})
	} else {
		options = append(options, standing)
		if input.Requested.TTLSeconds == nil || *input.Requested.TTLSeconds != sixHours {
			options = append(options, domain.Option{Label: "6 hours", Scope: domain.ScopeAgent, TTLSeconds: &sixHours})
		}
	}
	writeJSON(response, http.StatusOK, domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: fixedPayload, RequestedOption: input.Requested, ApprovalOptions: options, Display: domain.Display{Title: "Canary status read", Summary: "Read the fixed, non-secret Canary status value"}})
}

func (c *canary) mcp(response http.ResponseWriter, request *http.Request) {
	body, err := io.ReadAll(io.LimitReader(request.Body, 1024*1024+1))
	if err != nil || len(body) == 0 || len(body) > 1024*1024 {
		rpcError(response, nil, -32600, "Invalid Request")
		return
	}
	var rpc struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if requestattestation.DecodeStrict(body, 1024*1024, &rpc) != nil || rpc.JSONRPC != "2.0" {
		rpcError(response, rpc.ID, -32600, "Invalid Request")
		return
	}
	switch rpc.Method {
	case "initialize":
		rpcResult(response, rpc.ID, map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{"listChanged": false}}, "serverInfo": map[string]any{"name": "nebartva-canary", "version": "v1"}})
	case "notifications/initialized":
		response.WriteHeader(http.StatusAccepted)
	case "tools/list":
		rpcResult(response, rpc.ID, map[string]any{"tools": []map[string]any{{"name": "canary_read", "description": "Return the fixed Canary value after local policy and an online Nebartva decision allow it.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false}}}})
	case "tools/call":
		var call struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if requestattestation.DecodeStrict(rpc.Params, 64*1024, &call) != nil || call.Name != "canary_read" || call.Arguments == nil || len(call.Arguments) != 0 {
			rpcError(response, rpc.ID, -32602, "Invalid params")
			return
		}
		c.read(response, request, body, rpc.ID)
	default:
		rpcError(response, rpc.ID, -32601, "Method not found")
	}
}

func (c *canary) read(response http.ResponseWriter, request *http.Request, body []byte, id json.RawMessage) {
	attestations := request.Header.Values(nebartvaclient.HeaderName)
	if len(attestations) != 1 || attestations[0] == "" || strings.TrimSpace(attestations[0]) != attestations[0] {
		rpcText(response, id, map[string]string{"error": "request_attestation_invalid"}, true)
		return
	}
	binding, err := requestattestation.NewBinding(request.Method, request.URL.RequestURI(), request.Header, body, request.Header.Get("Idempotency-Key"))
	if err != nil {
		rpcText(response, id, map[string]string{"error": "request_invalid"}, true)
		return
	}
	authorization := requestattestation.AuthorizationRequest{
		Version:     requestattestation.AuthorizationVersion,
		Attestation: attestations[0],
		Observed:    binding,
		Capability:  requestattestation.Capability{Type: "canary.read", Payload: fixedPayload, Scope: domain.ScopeSession},
		Operation:   requestattestation.OperationMetadata{OperationID: request.Header.Get("Idempotency-Key")},
	}
	decision, err := c.authorize(request.Context(), authorization)
	if err != nil {
		rpcText(response, id, map[string]string{"error": "authority_unavailable"}, true)
		return
	}
	// Ask by session and honor every strictly decoded allow: Nebartva decides
	// whether a session grant or the agent's grant covers this session, and
	// the service applies no local veto on scope or standing.
	if decision.Allowed {
		rpcText(response, id, map[string]any{"value": "green", "grant_id": decision.GrantID, "correlation_id": decision.CorrelationID, "retry": decision.Retry}, false)
		return
	}
	rpcText(response, id, map[string]any{"error": decision.Reason, "correlation_id": decision.CorrelationID, "retry": decision.Retry}, true)
}

func (c *canary) authorize(ctx context.Context, authorization requestattestation.AuthorizationRequest) (requestattestation.AuthorizationResponse, error) {
	body, err := json.Marshal(authorization)
	if err != nil {
		return requestattestation.AuthorizationResponse{}, err
	}
	endpoint := strings.TrimRight(c.config.AuthorityURL, "/") + "/v1/request-authorize"
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return requestattestation.AuthorizationResponse{}, err
	}
	request.Header.Set("Authorization", "Bearer "+string(c.config.ServiceToken))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	authorityResponse, err := c.http.Do(request)
	if err != nil {
		return requestattestation.AuthorizationResponse{}, errors.New("authority unavailable")
	}
	defer authorityResponse.Body.Close()
	if authorityResponse.StatusCode < 200 || authorityResponse.StatusCode >= 300 {
		return requestattestation.AuthorizationResponse{}, errors.New("authority rejected request")
	}
	return nebartvaclient.DecodeAuthorizationResponse(authorityResponse.Body, 64*1024)
}

func bearer(value string) (string, bool) {
	if !strings.HasPrefix(value, "Bearer ") || strings.Count(value, " ") != 1 {
		return "", false
	}
	token := strings.TrimPrefix(value, "Bearer ")
	return token, token != "" && !strings.ContainsAny(token, "\r\n")
}
func tokenHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
func decodeJSON(request *http.Request, destination any, maximum int64) error {
	decoder := json.NewDecoder(io.LimitReader(request.Body, maximum+1))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		response.Header().Set("Cache-Control", "no-store")
		response.Header().Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(response, request)
	})
}
func writeJSON(response http.ResponseWriter, status int, value any) {
	response.Header().Set("Content-Type", "application/json")
	response.WriteHeader(status)
	_ = json.NewEncoder(response).Encode(value)
}
func writeError(response http.ResponseWriter, status int, code string) {
	writeJSON(response, status, map[string]any{"error": map[string]string{"code": code}})
}
func rpcResult(response http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(response, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}
func rpcError(response http.ResponseWriter, id json.RawMessage, code int, message string) {
	writeJSON(response, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}})
}
func rpcText(response http.ResponseWriter, id json.RawMessage, value any, isError bool) {
	encoded, _ := json.Marshal(value)
	rpcResult(response, id, map[string]any{"content": []map[string]string{{"type": "text", "text": string(encoded)}}, "isError": isError})
}

// timeoutWithin reports whether the timeout is whole seconds in
// [minimum, maximum].
func timeoutWithin(value duration.Duration, minimum, maximum time.Duration) bool {
	_, whole := value.WholeSeconds()
	return whole && value.Std() >= minimum && value.Std() <= maximum
}
