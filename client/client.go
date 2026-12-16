// Package client provides fail-closed request-attestation helpers for Go
// resource clients. Credential and assertion values are never included in
// errors or formatted output.
package client

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

const (
	DefaultSocketPath = "/run/nebartva/request-signer.sock"
	AssertionEnv      = "NEBARTVA_SESSION_ASSERTION"
	SocketEnv         = "NEBARTVA_REQUEST_SIGNER_SOCKET"
	HeaderName        = "Nebartva-Request"
)

type Error struct{ category string }

func (e *Error) Error() string { return e.category }

func failure(category string) error { return &Error{category: category} }

type Client struct {
	SocketPath     string
	Assertion      func() string
	Timeout        time.Duration
	ServiceOrigins map[string]string
}

type Result struct {
	Attestation   string
	CorrelationID string
	ExpiresAt     time.Time
}

func (Result) String() string   { return "[REDACTED request attestation]" }
func (Result) GoString() string { return "[REDACTED request attestation]" }

type RequestBinding = requestattestation.RequestBinding
type AuthorizationRequest = requestattestation.AuthorizationRequest
type AuthorizationResponse = requestattestation.AuthorizationResponse
type Capability = requestattestation.Capability

// ResponseDetailCoverage is the AuthorizationRequest.ResponseDetail value that
// asks Nebartva to add covered_by, standing, and overridden to its answer.
// Send it only to an authority that supports it; older authorities reject the
// unknown request field.
const ResponseDetailCoverage = domain.ResponseDetailCoverage

// SessionCapability builds the default check: is the verified session covered,
// by a session grant or by the agent's grant, for this exact capability.
func SessionCapability(capabilityType string, payload json.RawMessage) Capability {
	return Capability{Type: capabilityType, Payload: payload, Scope: domain.ScopeSession}
}

func FromEnvironment() *Client {
	return &Client{
		SocketPath: strings.TrimSpace(os.Getenv(SocketEnv)),
		Assertion:  func() string { return strings.TrimSpace(os.Getenv(AssertionEnv)) },
		Timeout:    5 * time.Second,
	}
}

func (c *Client) Attest(ctx context.Context, serviceID, method, pathQuery string, headers http.Header, body []byte, idempotencyKey string) (Result, error) {
	return c.attest(ctx, serviceID, method, pathQuery, headers, base64.RawURLEncoding.EncodeToString(body), "", idempotencyKey)
}

// AttestDigest binds a streamed request to its precomputed SHA-256 digest.
func (c *Client) AttestDigest(ctx context.Context, serviceID, method, pathQuery string, headers http.Header, digest, idempotencyKey string) (Result, error) {
	return c.attest(ctx, serviceID, method, pathQuery, headers, "", digest, idempotencyKey)
}

func (c *Client) attest(ctx context.Context, serviceID, method, pathQuery string, headers http.Header, bodyBase64, digest, idempotencyKey string) (Result, error) {
	socketPath := strings.TrimSpace(c.SocketPath)
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	assertion := ""
	if c.Assertion != nil {
		assertion = c.Assertion()
	}
	selected := map[string]string{}
	for _, name := range []string{"Content-Type", "Idempotency-Key"} {
		values := headers.Values(name)
		if len(values) > 1 {
			return Result{}, failure("request_invalid")
		}
		if len(values) == 1 {
			selected[strings.ToLower(name)] = strings.TrimSpace(values[0])
		}
	}
	request := requestattestation.SignerRequest{Version: requestattestation.SignerProtocolVersion, Assertion: assertion, ServiceID: serviceID, Method: method, PathQuery: pathQuery, Headers: selected, BodyBase64: bodyBase64, BodySHA256: digest, IdempotencyKey: idempotencyKey}
	if _, err := request.Digest(requestattestation.MaximumBodyBytes); err != nil {
		return Result{}, failure("request_invalid")
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return Result{}, failure("request_invalid")
	}
	timeout := c.Timeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 5 * time.Second
	}
	callContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(callContext, "unix", socketPath)
	if err != nil {
		return Result{}, failure("signer_unavailable")
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(timeout))
	if _, err := connection.Write(append(encoded, '\n')); err != nil {
		return Result{}, failure("signer_unavailable")
	}
	line, err := bufio.NewReaderSize(io.LimitReader(connection, 64*1024+1), 64*1024).ReadBytes('\n')
	if err != nil || len(line) < 2 || len(line) > 64*1024 {
		return Result{}, failure("signer_response_invalid")
	}
	line = line[:len(line)-1]
	var response requestattestation.SignerResponse
	if requestattestation.DecodeStrict(line, 64*1024, &response) != nil || response.Version != requestattestation.SignerProtocolVersion || response.Attestation == "" || response.CorrelationID == "" || response.ExpiresAt <= time.Now().Unix() {
		var denied requestattestation.ErrorResponse
		if requestattestation.DecodeStrict(line, 64*1024, &denied) == nil && denied.Version == requestattestation.SignerProtocolVersion && denied.Error != "" {
			return Result{}, failure("signer_rejected")
		}
		return Result{}, failure("signer_response_invalid")
	}
	return Result{Attestation: response.Attestation, CorrelationID: response.CorrelationID, ExpiresAt: time.Unix(response.ExpiresAt, 0).UTC()}, nil
}

func (c *Client) Attach(ctx context.Context, request *http.Request, serviceID string, body []byte, idempotencyKey string) (Result, error) {
	if request != nil && request.Header != nil {
		request.Header.Del(HeaderName)
	}
	if request == nil || request.URL == nil || !request.URL.IsAbs() || request.URL.User != nil || request.URL.Fragment != "" {
		return Result{}, failure("request_invalid")
	}
	expected, ok := c.ServiceOrigins[serviceID]
	origin, err := url.Parse(expected)
	if !ok || err != nil || origin.Scheme == "" || origin.Host == "" || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || origin.Path != "" || origin.Scheme != request.URL.Scheme || origin.Host != request.URL.Host {
		return Result{}, failure("request_invalid")
	}
	result, err := c.Attest(ctx, serviceID, request.Method, request.URL.RequestURI(), request.Header, body, idempotencyKey)
	if err != nil {
		return Result{}, err
	}
	if request.Header == nil {
		request.Header = make(http.Header)
	}
	request.Header.Set(HeaderName, result.Attestation)
	return result, nil
}

func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Timeout: timeout, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
}

// DecodeAuthorizationResponse validates an authority answer. It does not
// interpret Retry: an allow with Retry set means the attestation was already
// used and the authority is repeating its recorded answer. Callers that must
// refuse replays check Retry themselves, as the resource packages do
// (replay_detected).
func DecodeAuthorizationResponse(body io.Reader, maximum int64) (AuthorizationResponse, error) {
	if maximum < 1 || maximum > 1024*1024 {
		maximum = 64 * 1024
	}
	data, err := io.ReadAll(io.LimitReader(body, maximum+1))
	if err != nil || int64(len(data)) > maximum {
		return AuthorizationResponse{}, failure("authority_response_invalid")
	}
	var response AuthorizationResponse
	if requestattestation.DecodeStrict(data, int(maximum), &response) != nil || response.Version != requestattestation.AuthorizationVersion {
		return AuthorizationResponse{}, failure("authority_response_invalid")
	}
	validScope := response.Scope == domain.ScopeSession || response.Scope == domain.ScopeAgent
	if len(response.GrantID) > 128 || len(response.Reason) > 128 || len(response.CorrelationID) > 128 ||
		(response.Scope != "" && !validScope) ||
		(response.Allowed && (response.GrantID == "" || !validScope)) ||
		(!response.Allowed && (response.GrantID != "" || response.Reason == "")) ||
		!validCoverage(response) || !validPrincipal(response) {
		return AuthorizationResponse{}, failure("authority_response_invalid")
	}
	return response, nil
}

// validPrincipal checks the optional principal, present only in an allow
// whose request set include_principal.
func validPrincipal(response AuthorizationResponse) bool {
	principal := response.Principal
	if principal == nil {
		return true
	}
	return response.Allowed && requestattestation.ValidAgentID(principal.AgentID) && requestattestation.ValidID(principal.RuntimeID) &&
		principal.SessionFingerprint != "" && len(principal.SessionFingerprint) <= 128 &&
		(principal.RelayID == "" || requestattestation.ValidID(principal.RelayID))
}

// validCoverage checks the optional coverage fields. They are absent unless
// the request opted in; when present they must agree with each other and with
// the V1 fields.
func validCoverage(response AuthorizationResponse) bool {
	if response.CoveredBy == nil && response.Standing == nil && response.Overridden == nil {
		return true
	}
	if response.Standing == nil || response.Overridden == nil {
		return false
	}
	if !response.Allowed {
		return response.CoveredBy == nil && !*response.Standing && !*response.Overridden
	}
	return response.CoveredBy != nil && *response.CoveredBy == response.Scope && *response.Standing == (response.ExpiresAt == nil)
}

func IsCategory(err error, category string) bool {
	var target *Error
	return errors.As(err, &target) && target.category == category
}
