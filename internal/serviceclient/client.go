package serviceclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/canonicaljson"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

var (
	ErrUnavailable = errors.New("validation_unavailable")
	ErrInvalid     = errors.New("validation_invalid")
	ErrRejected    = errors.New("validation_rejected")

	ErrRevocationUndelivered = errors.New("revocation_undelivered")
)

// RejectionError carries only allowlisted, non-secret validation constraints.
type RejectionError struct {
	Code          string
	MaxTTLSeconds int64
}

func (e *RejectionError) Error() string { return ErrRejected.Error() }
func (e *RejectionError) Unwrap() error { return ErrRejected }

type Client struct {
	ResolveMaterial func(context.Context, string) (config.ServiceConfig, error)
	http            *http.Client
	services        map[string]runtimeService
	limits          atomic.Pointer[limits]
}

// limits are the operator-managed callback bounds, replaced whole when the
// policy changes. The timeout bounds each validation callback.
type limits struct {
	timeout    time.Duration
	maxPayload int
	maxDepth   int
	maxOptions int
}

// Limits is a snapshot of the callback bounds in effect.
type Limits struct {
	Timeout    time.Duration
	MaxPayload int
	MaxDepth   int
	MaxOptions int
}

// Limits reports the callback bounds in effect.
func (c *Client) Limits() Limits {
	l := c.limits.Load()
	return Limits{Timeout: l.timeout, MaxPayload: l.maxPayload, MaxDepth: l.maxDepth, MaxOptions: l.maxOptions}
}

// SetLimits applies the request limits of cfg to later callbacks.
func (c *Client) SetLimits(cfg *config.Config) {
	c.limits.Store(&limits{timeout: cfg.ValidationTimeout(), maxPayload: cfg.Requests.MaximumPayloadBytes, maxDepth: cfg.Requests.MaximumPayloadDepth, maxOptions: cfg.Requests.MaximumApprovalOptions})
}

// runtimeService holds one service's callback origin; both callback URLs are
// derived from it and never stored.
type runtimeService struct {
	origin string
	token  string
}

func New(cfg *config.Config) *Client {
	services := make(map[string]runtimeService, len(cfg.Services))
	for _, service := range cfg.Services {
		services[service.ID] = runtimeService{origin: service.CallbackOrigin, token: service.ValidationCallbackToken.Value()}
	}
	client := &Client{
		http: &http.Client{
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
		services: services,
	}
	client.SetLimits(cfg)
	return client
}

func (c *Client) Validate(ctx context.Context, service domain.Service, request domain.ValidationRequest) (domain.ValidationResponse, []byte, error) {
	runtime, ok := c.services[service.ID]
	if c.ResolveMaterial != nil {
		material, err := c.ResolveMaterial(ctx, service.ID)
		if err != nil {
			return domain.ValidationResponse{}, nil, ErrUnavailable
		}
		runtime = runtimeService{origin: material.CallbackOrigin, token: material.ValidationCallbackToken.Value()}
		ok = true
	}
	if !ok || runtime.origin != service.CallbackOrigin || runtime.token == "" || !config.ValidCallbackOrigin(runtime.origin) {
		return domain.ValidationResponse{}, nil, ErrUnavailable
	}
	body, err := json.Marshal(request)
	if err != nil {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	bounds := c.limits.Load()
	// The callback budget covers the request and reading the response.
	ctx, cancel := context.WithTimeout(ctx, bounds.timeout)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, config.ValidationCallbackURL(runtime.origin), bytes.NewReader(body))
	if err != nil {
		return domain.ValidationResponse{}, nil, ErrUnavailable
	}
	httpRequest.Header.Set("Authorization", "Bearer "+runtime.token)
	httpRequest.Header.Set("Content-Type", "application/json")
	httpRequest.Header.Set("Accept", "application/json")
	response, err := c.http.Do(httpRequest)
	if err != nil {
		return domain.ValidationResponse{}, nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return domain.ValidationResponse{}, nil, ErrUnavailable
	}
	if mediaType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0])); mediaType != "application/json" {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	limited := io.LimitReader(response.Body, int64(bounds.maxPayload*2+16*1024)+1)
	responseBody, err := io.ReadAll(limited)
	if err != nil || len(responseBody) == 0 || len(responseBody) > bounds.maxPayload*2+16*1024 {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(responseBody))
	decoder.DisallowUnknownFields()
	var validation domain.ValidationResponse
	if err := decoder.Decode(&validation); err != nil {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	if err := ensureEOF(decoder); err != nil {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	if !validation.Valid {
		switch validation.RejectionCode {
		case "":
			if validation.MaxTTLSeconds != 0 {
				return domain.ValidationResponse{}, nil, ErrInvalid
			}
		case "request_invalid", "scope_unsupported", "standing_unsupported", "capability_invalid":
			if validation.MaxTTLSeconds != 0 {
				return domain.ValidationResponse{}, nil, ErrInvalid
			}
		case "ttl_out_of_range":
			if validation.MaxTTLSeconds < 1 || validation.MaxTTLSeconds > domain.MaxFiniteTTLSeconds {
				return domain.ValidationResponse{}, nil, ErrInvalid
			}
		default:
			return domain.ValidationResponse{}, nil, ErrInvalid
		}
		return domain.ValidationResponse{}, nil, &RejectionError{Code: validation.RejectionCode, MaxTTLSeconds: validation.MaxTTLSeconds}
	}
	if validation.RejectionCode != "" || validation.MaxTTLSeconds != 0 {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	canonicalPayload, err := canonicaljson.Canonicalize(validation.CanonicalPayload, bounds.maxPayload, bounds.maxDepth)
	if err != nil || validation.CanonicalType == "" || len(validation.CanonicalType) > 128 || len(validation.Display.Title) == 0 || len(validation.Display.Title) > 160 || len(validation.Display.Summary) == 0 || len(validation.Display.Summary) > 1000 {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	if len(validation.AdditionalData) > 0 && !bytes.Equal(bytes.TrimSpace(validation.AdditionalData), []byte("null")) {
		additionalData, err := canonicaljson.Canonicalize(validation.AdditionalData, bounds.maxPayload, bounds.maxDepth)
		if err != nil {
			return domain.ValidationResponse{}, nil, ErrInvalid
		}
		validation.AdditionalData = additionalData
	} else {
		validation.AdditionalData = nil
	}
	if err := validation.RequestedOption.Validate(); err != nil || !sameOption(validation.RequestedOption, request.Requested) {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	if len(validation.ApprovalOptions) > bounds.maxOptions {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	seen := map[string]bool{optionKey(validation.RequestedOption): true}
	for _, option := range validation.ApprovalOptions {
		if err := option.Validate(); err != nil || option.Label == "" || len(option.Label) > 80 || seen[optionKey(option)] {
			return domain.ValidationResponse{}, nil, ErrInvalid
		}
		seen[optionKey(option)] = true
	}
	validation.CanonicalPayload = canonicalPayload
	snapshot, err := json.Marshal(validation)
	if err != nil {
		return domain.ValidationResponse{}, nil, ErrInvalid
	}
	return validation, snapshot, nil
}

// NotifyRevocation pushes one grant revocation to the owning service's derived
// revocation callback, {callback_origin}/.well-known/nebartva/revocations,
// authenticated with that service's callback credential. Every service is
// pushed; one that keeps no grant state acknowledges with any 2xx. Redirects
// and every other status are failures.
func (c *Client) NotifyRevocation(ctx context.Context, serviceID string, notification domain.GrantRevocationNotification) error {
	runtime, ok := c.services[serviceID]
	if c.ResolveMaterial != nil {
		material, err := c.ResolveMaterial(ctx, serviceID)
		if err != nil {
			return fmt.Errorf("%w: service_material_unavailable", ErrRevocationUndelivered)
		}
		runtime = runtimeService{origin: material.CallbackOrigin, token: material.ValidationCallbackToken.Value()}
		ok = true
	}
	if !ok {
		return fmt.Errorf("%w: service_material_unavailable", ErrRevocationUndelivered)
	}
	if runtime.token == "" || !config.ValidCallbackOrigin(runtime.origin) {
		return fmt.Errorf("%w: service_material_invalid", ErrRevocationUndelivered)
	}
	body, err := json.Marshal(notification)
	if err != nil {
		return fmt.Errorf("%w: payload_invalid", ErrRevocationUndelivered)
	}
	ctx, cancel := context.WithTimeout(ctx, c.limits.Load().timeout)
	defer cancel()
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, config.RevocationCallbackURL(runtime.origin), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%w: request_invalid", ErrRevocationUndelivered)
	}
	httpRequest.Header.Set("Authorization", "Bearer "+runtime.token)
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := c.http.Do(httpRequest)
	if err != nil {
		return fmt.Errorf("%w: transport_failed", ErrRevocationUndelivered)
	}
	defer response.Body.Close()
	// Drain a bounded amount so the connection can be reused; content is ignored.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return fmt.Errorf("%w: http_status_%d", ErrRevocationUndelivered, response.StatusCode)
	}
	return nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func sameOption(left, right domain.Option) bool {
	return optionKey(left) == optionKey(right)
}

func optionKey(option domain.Option) string {
	ttl := ""
	if option.TTLSeconds != nil {
		ttl = fmt.Sprint(*option.TTLSeconds)
	}
	return strings.Join([]string{string(option.Scope), fmt.Sprint(option.Standing), ttl}, "|")
}

func Offered(validation domain.ValidationResponse, index int) (domain.Option, bool) {
	options := append([]domain.Option{validation.RequestedOption}, validation.ApprovalOptions...)
	if index < 0 || index >= len(options) {
		return domain.Option{}, false
	}
	return options[index], true
}
