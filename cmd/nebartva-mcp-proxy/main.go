package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	nebartvaclient "github.com/carlos-sarmiento/nebartva/client"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/securefile"
)

const (
	defaultTimeoutSeconds       = 60
	defaultMaximumResponseBytes = 256 * 1024 * 1024
	maximumLineBytes            = 64 * 1024 * 1024
	// maximumTokenBytes fits a legacy V1 token signed with ML-DSA-65.
	maximumTokenBytes = 8192
)

type proxyConfig struct {
	UpstreamURL           string `yaml:"upstream_url"`
	UpstreamKind          string `yaml:"upstream_kind"`
	IdentityMode          string `yaml:"identity_mode"`
	ServiceID             string `yaml:"service_id"`
	OrdinaryAuthTokenFile string `yaml:"ordinary_auth_token_file"`
	TimeoutSeconds        int    `yaml:"timeout_seconds"`
	MaximumResponseBytes  int64  `yaml:"maximum_response_bytes"`
}

type proxy struct {
	config    proxyConfig
	tokenFile string
	approval  string
	// approvalFile, when set, is reread for every request instead of
	// approval, so a helper such as nebartva-agent can rotate the proof.
	approvalFile string
	http         *http.Client
	attestation  requestAttester
}

type requestAttester interface {
	Attest(context.Context, string, string, string, http.Header, []byte, string) (nebartvaclient.Result, error)
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if err := run(); err != nil {
		logger.Error("nebartva MCP proxy stopped", "error", safeCategory(err))
		os.Exit(1)
	}
}

func run() error {
	configValue, err := loadConfigFromArguments(os.Args[1:])
	if err != nil {
		return errors.New("configuration rejected")
	}
	tokenFile := ""
	approval, approvalFile := "", ""
	var attestationClient *nebartvaclient.Client
	switch configValue.IdentityMode {
	case "legacy-v1":
		tokenFile = strings.TrimSpace(os.Getenv("AGENT_SESSION_TOKEN_FILE"))
		if tokenFile == "" {
			return errors.New("agent identity file path required")
		}
	case "request-attestation":
		assertion, assertionFile, err := assertionSource(nebartvaclient.AssertionEnv)
		if err != nil {
			return errors.New("signed session assertion required")
		}
		attestationClient = nebartvaclient.FromEnvironment()
		if assertionFile != "" {
			attestationClient.Assertion = func() string {
				value, _ := readAssertion(assertionFile)
				return value
			}
		} else {
			attestationClient.Assertion = func() string { return assertion }
		}
	default:
		return errors.New("identity mode rejected")
	}
	if configValue.UpstreamKind == "authority" {
		var err error
		approval, approvalFile, err = assertionSource(requestattestation.ApprovalProofEnv)
		if err != nil {
			return errors.New("signed approval assertion required")
		}
	}
	proxy := &proxy{
		config: configValue, tokenFile: tokenFile, approval: approval, approvalFile: approvalFile,
		http:        &http.Client{Timeout: time.Duration(configValue.TimeoutSeconds) * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		attestation: attestationClient,
	}
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), maximumLineBytes)
	writer := bufio.NewWriter(os.Stdout)
	defer writer.Flush()
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		response := proxy.forward(context.Background(), line)
		if len(response) == 0 {
			continue
		}
		if _, err := writer.Write(append(response, '\n')); err != nil {
			return errors.New("stdio write failed")
		}
		if err := writer.Flush(); err != nil {
			return errors.New("stdio flush failed")
		}
	}
	if err := scanner.Err(); err != nil {
		return errors.New("stdio request exceeded bounds")
	}
	return nil
}

func (p *proxy) forward(ctx context.Context, message []byte) (result []byte) {
	requestID := extractID(message)
	// JSON-RPC notifications never receive a response on the stdio transport.
	if string(requestID) == "null" {
		defer func() { result = nil }()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.UpstreamURL, bytes.NewReader(message))
	if err != nil {
		return rpcFailure(requestID, "upstream_unavailable")
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	if p.config.UpstreamKind == "authority" {
		approval := p.approval
		if p.approvalFile != "" {
			if approval, err = readAssertion(p.approvalFile); err != nil {
				return rpcFailure(requestID, "approval_assertion_invalid")
			}
		}
		request.Header.Set(requestattestation.ApprovalProofHeader, approval)
	}
	if p.config.IdentityMode == "legacy-v1" {
		identityToken, err := readToken(p.tokenFile)
		if err != nil {
			return rpcFailure(requestID, "agent_token_invalid")
		}
		request.Header.Set("Agent-Session", identityToken)
	} else {
		result, err := p.attestation.Attest(ctx, p.config.ServiceID, request.Method, request.URL.RequestURI(), request.Header, message, "")
		if err != nil {
			return rpcFailure(requestID, "request_attestation_unavailable")
		}
		request.Header.Set(nebartvaclient.HeaderName, result.Attestation)
	}
	if p.config.OrdinaryAuthTokenFile != "" {
		authToken, err := readToken(p.config.OrdinaryAuthTokenFile)
		if err != nil {
			return rpcFailure(requestID, "upstream_auth_unavailable")
		}
		request.Header.Set("Authorization", "Bearer "+authToken)
	}
	response, err := p.http.Do(request)
	if err != nil {
		return rpcFailure(requestID, "upstream_unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return rpcFailure(requestID, "upstream_rejected")
	}
	if response.ContentLength > p.config.MaximumResponseBytes {
		return rpcFailure(requestID, "upstream_response_invalid")
	}
	// LimitReader enforces the ceiling without preallocating it. ReadAll grows
	// storage only as response bytes arrive.
	body, err := io.ReadAll(io.LimitReader(response.Body, p.config.MaximumResponseBytes+1))
	if err != nil || len(body) == 0 || int64(len(body)) > p.config.MaximumResponseBytes {
		return rpcFailure(requestID, "upstream_response_invalid")
	}
	if strings.HasPrefix(response.Header.Get("Content-Type"), "text/event-stream") {
		return decodeEvents(requestID, body)
	}
	var compact bytes.Buffer
	if json.Compact(&compact, body) != nil {
		return rpcFailure(requestID, "upstream_response_invalid")
	}
	return compact.Bytes()
}

// A POST event stream ends after the request result. Forward each data message
// as one compact JSON-RPC line; SSE framing must not reach the stdio client.
func decodeEvents(id json.RawMessage, body []byte) []byte {
	normalized := strings.ReplaceAll(string(body), "\r\n", "\n")
	var messages [][]byte
	for _, event := range strings.Split(normalized, "\n\n") {
		var data []string
		for _, line := range strings.Split(event, "\n") {
			if strings.HasPrefix(line, "data:") {
				data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
			}
		}
		if len(data) == 0 {
			continue
		}
		var compact bytes.Buffer
		if json.Compact(&compact, []byte(strings.Join(data, "\n"))) != nil {
			return rpcFailure(id, "upstream_response_invalid")
		}
		messages = append(messages, compact.Bytes())
	}
	if len(messages) == 0 {
		return rpcFailure(id, "upstream_response_invalid")
	}
	return bytes.Join(messages, []byte("\n"))
}

func loadConfigFromArguments(arguments []string) (proxyConfig, error) {
	if len(arguments) == 0 {
		return proxyConfig{}, errors.New("upstream URL required")
	}
	flags := flag.NewFlagSet("nebartva-mcp-proxy", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	cfg := proxyConfig{UpstreamURL: strings.TrimSpace(arguments[0])}
	flags.StringVar(&cfg.UpstreamKind, "upstream-kind", "", "required upstream kind: authority or resource")
	flags.StringVar(&cfg.IdentityMode, "identity-mode", "", "required identity mode: legacy-v1 or request-attestation")
	flags.StringVar(&cfg.ServiceID, "service-id", "", "Nebartva destination service ID")
	var legacyServiceID string
	flags.StringVar(&legacyServiceID, "service-alias", "", "deprecated: use --service-id")
	flags.StringVar(&cfg.OrdinaryAuthTokenFile, "ordinary-auth-token-file", "", "optional upstream bearer-token file")
	flags.IntVar(&cfg.TimeoutSeconds, "timeout-seconds", defaultTimeoutSeconds, "upstream request timeout")
	flags.Int64Var(&cfg.MaximumResponseBytes, "maximum-response-bytes", defaultMaximumResponseBytes, "maximum upstream response size")
	if err := flags.Parse(arguments[1:]); err != nil || flags.NArg() != 0 {
		return proxyConfig{}, errors.New("proxy arguments rejected")
	}
	cfg.OrdinaryAuthTokenFile = strings.TrimSpace(cfg.OrdinaryAuthTokenFile)
	cfg.UpstreamKind = strings.TrimSpace(cfg.UpstreamKind)
	cfg.IdentityMode = strings.TrimSpace(cfg.IdentityMode)
	cfg.ServiceID = strings.TrimSpace(cfg.ServiceID)
	legacyServiceID = strings.TrimSpace(legacyServiceID)
	if cfg.ServiceID != "" && legacyServiceID != "" {
		return proxyConfig{}, errors.New("duplicate service ID")
	}
	if cfg.ServiceID == "" {
		cfg.ServiceID = legacyServiceID
	}
	parsed, err := url.Parse(cfg.UpstreamURL)
	if err != nil || parsed.User != nil || parsed.Host == "" || (parsed.Scheme != "https" && !(parsed.Scheme == "http" && loopback(parsed.Hostname()))) {
		return proxyConfig{}, errors.New("upstream URL rejected")
	}
	if cfg.TimeoutSeconds < 1 || cfg.TimeoutSeconds > 120 || cfg.MaximumResponseBytes < 1024 || cfg.MaximumResponseBytes > 256*1024*1024 {
		return proxyConfig{}, errors.New("proxy bounds rejected")
	}
	if cfg.IdentityMode != "legacy-v1" && cfg.IdentityMode != "request-attestation" {
		return proxyConfig{}, errors.New("identity mode rejected")
	}
	if cfg.UpstreamKind != "authority" && cfg.UpstreamKind != "resource" {
		return proxyConfig{}, errors.New("upstream kind rejected")
	}
	if cfg.UpstreamKind == "authority" && cfg.IdentityMode != "legacy-v1" {
		return proxyConfig{}, errors.New("authority identity mode rejected")
	}
	if (cfg.IdentityMode == "request-attestation") != (cfg.ServiceID != "") {
		return proxyConfig{}, errors.New("service ID rejected")
	}
	return cfg, nil
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func readToken(path string) (string, error) {
	return securefile.ReadCredential(path, maximumTokenBytes)
}

// assertionFileSuffix names the file variant of an assertion variable. The
// file is reread for every request, because assertions live at most ten
// minutes while the proxy runs for the whole agent session.
const assertionFileSuffix = "_FILE"

// assertionSource reads exactly one of NAME (the assertion itself, fixed for
// the process) or NAME_FILE (a protected file reread per request). The file
// must be readable at startup so a bad path fails fast.
func assertionSource(name string) (value, path string, err error) {
	value = strings.TrimSpace(os.Getenv(name))
	path = strings.TrimSpace(os.Getenv(name + assertionFileSuffix))
	switch {
	case value != "" && path != "":
		return "", "", errors.New("assertion configured twice")
	case path != "":
		if _, err := readAssertion(path); err != nil {
			return "", "", err
		}
		return "", path, nil
	case value == "" || len(value) > requestattestation.MaximumCompactBytes:
		return "", "", errors.New("assertion required")
	}
	return value, "", nil
}

func readAssertion(path string) (string, error) {
	return securefile.ReadCredential(path, requestattestation.MaximumCompactBytes)
}

func extractID(message []byte) json.RawMessage {
	var envelope struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(message, &envelope) != nil || len(envelope.ID) == 0 {
		return json.RawMessage("null")
	}
	return envelope.ID
}

func rpcFailure(id json.RawMessage, category string) []byte {
	response := map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32000, "message": category}}
	encoded, _ := json.Marshal(response)
	return encoded
}

func safeCategory(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
