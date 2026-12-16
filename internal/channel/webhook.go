package channel

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

// Webhook approval notifications. See "Webhook approvals" in the README and
// the contracts/v1/webhook-*.json fixtures for the wire format.
const (
	WebhookVersion         = "nebartva.approval-webhook.v1"
	WebhookIDHeader        = "Nebartva-Webhook-Id"
	WebhookEventHeader     = "Nebartva-Webhook-Event"
	WebhookTimestampHeader = "Nebartva-Webhook-Timestamp"
	WebhookSignatureHeader = "Nebartva-Webhook-Signature"

	WebhookEventApprovalRequested = "approval.requested"
	WebhookEventApprovalSettled   = "approval.settled"
	WebhookEventReleaseRequested  = "release.requested"
	WebhookEventReleaseSettled    = "release.settled"

	// webhookTimeout bounds one delivery, including connect and TLS. A slow
	// receiver must not hold the notification lock for long; a failed
	// delivery is retried by maintenance.
	webhookTimeout = 5 * time.Second
	// webhookResponseLimit is how much of a response body is drained so the
	// connection can be reused. The body is never interpreted.
	webhookResponseLimit = 64 * 1024
)

// WebhookNotification is the JSON body of every webhook delivery. Exactly one
// of Request and Release is present; Decision accompanies the settled events.
type WebhookNotification struct {
	Version   string           `json:"version"`
	EventID   string           `json:"event_id"`
	Event     string           `json:"event"`
	WebhookID string           `json:"webhook_id"`
	Request   *WebhookRequest  `json:"request,omitempty"`
	Release   *WebhookRelease  `json:"release,omitempty"`
	Decision  *WebhookDecision `json:"decision,omitempty"`
}

// WebhookRequest describes a pending grant request. Every field outside
// Untrusted was verified or produced by Nebartva and the owning service;
// Untrusted holds text the requesting agent wrote.
type WebhookRequest struct {
	ID          string            `json:"id"`
	AgentID     string            `json:"agent_id"`
	Service     WebhookService    `json:"service"`
	Capability  WebhookCapability `json:"capability"`
	Options     []domain.Option   `json:"options"`
	CreatedAt   string            `json:"created_at"`
	ExpiresAt   *string           `json:"expires_at"`
	OperatorURL string            `json:"operator_url"`
	Untrusted   WebhookUntrusted  `json:"untrusted"`
}

type WebhookService struct {
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
}

type WebhookCapability struct {
	Type           string          `json:"type"`
	Title          string          `json:"title"`
	Summary        string          `json:"summary"`
	Payload        json.RawMessage `json:"payload"`
	AdditionalData json.RawMessage `json:"additional_data,omitempty"`
}

// WebhookUntrusted holds agent-supplied text. Receivers must show it as a
// quotation and never act on it.
type WebhookUntrusted struct {
	Purpose string `json:"purpose"`
}

// WebhookRelease describes an agent's request to release one of its grants.
type WebhookRelease struct {
	ID             string         `json:"id"`
	GrantID        string         `json:"grant_id"`
	AgentID        string         `json:"agent_id"`
	Service        WebhookService `json:"service"`
	CapabilityType string         `json:"capability_type"`
	CreatedAt      string         `json:"created_at"`
	OperatorURL    string         `json:"operator_url"`
}

type WebhookDecision struct {
	State string `json:"state"`
	Actor string `json:"actor"`
}

type webhookEndpoint struct {
	url         string
	secret      []byte
	operatorURL string
}

// Webhook posts signed approval notifications to configured HTTPS endpoints.
// It only notifies: decisions are taken in the operator UI. A webhook has no
// inbound trust path (Nebartva cannot verify who answers a POST it sent, and
// a receiver that could approve would become a second approval authority), so
// ParseInteraction always refuses.
type Webhook struct {
	endpoints map[string]webhookEndpoint
	http      *http.Client
	now       func() time.Time
}

// NewWebhook builds the adapter for every configured webhook. Links point at
// each webhook's operator_url, or at publicOrigin + "/operator" when unset.
func NewWebhook(webhooks []config.WebhookConfig, publicOrigin string) (*Webhook, error) {
	adapter := &Webhook{
		endpoints: make(map[string]webhookEndpoint, len(webhooks)),
		// A nil Transport uses http.DefaultTransport. Redirects are refused:
		// the signed body goes only to the configured URL.
		http: &http.Client{Timeout: webhookTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:  func() time.Time { return time.Now().UTC() },
	}
	for _, webhook := range webhooks {
		if _, exists := adapter.endpoints[webhook.ID]; exists || webhook.ID == "" {
			return nil, errors.New("webhook ids must be unique and non-empty")
		}
		parsed, err := url.Parse(webhook.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return nil, fmt.Errorf("webhook %q url must be HTTPS", webhook.ID)
		}
		if len(webhook.SigningSecret.Value()) < config.MinimumWebhookSecretBytes {
			return nil, fmt.Errorf("webhook %q signing_secret is too short", webhook.ID)
		}
		operator := webhook.OperatorURL
		if operator == "" {
			operator = strings.TrimSuffix(publicOrigin, "/") + "/operator"
		}
		adapter.endpoints[webhook.ID] = webhookEndpoint{url: webhook.URL, secret: []byte(webhook.SigningSecret.Value()), operatorURL: strings.TrimSuffix(operator, "/")}
	}
	return adapter, nil
}

func (*Webhook) Name() string { return "webhook" }

// HasTarget reports whether id names a configured webhook.
func (w *Webhook) HasTarget(id string) bool {
	_, ok := w.endpoints[id]
	return ok
}

// WebhookOperatorLink is the operator UI address that opens one request.
func WebhookOperatorLink(operatorURL, requestID string) string {
	return strings.TrimSuffix(operatorURL, "/") + "/#requests?q=" + url.QueryEscape(requestID)
}

func webhookTime(value time.Time) string { return value.UTC().Format(time.RFC3339) }

// NewWebhookApprovalNotification builds the approval.requested body.
func NewWebhookApprovalNotification(webhookID, operatorURL string, request domain.Request) (WebhookNotification, error) {
	described, err := webhookRequest(operatorURL, request)
	if err != nil {
		return WebhookNotification{}, err
	}
	return WebhookNotification{Version: WebhookVersion, EventID: request.ID + ":requested", Event: WebhookEventApprovalRequested, WebhookID: webhookID, Request: &described}, nil
}

// NewWebhookSettledNotification builds the approval.settled body.
func NewWebhookSettledNotification(webhookID, operatorURL string, request domain.Request, state, actor string) (WebhookNotification, error) {
	described, err := webhookRequest(operatorURL, request)
	if err != nil {
		return WebhookNotification{}, err
	}
	return WebhookNotification{Version: WebhookVersion, EventID: request.ID + ":settled:" + state, Event: WebhookEventApprovalSettled, WebhookID: webhookID, Request: &described, Decision: &WebhookDecision{State: state, Actor: actor}}, nil
}

func webhookRequest(operatorURL string, request domain.Request) (WebhookRequest, error) {
	if request.ID == "" || !json.Valid(request.CanonicalPayload) {
		return WebhookRequest{}, ErrDelivery
	}
	options := append([]domain.Option{request.Validation.RequestedOption}, request.Validation.ApprovalOptions...)
	described := WebhookRequest{
		ID: request.ID, AgentID: request.AgentID,
		Service: WebhookService{ID: request.ServiceID, DisplayName: request.ServiceDisplayName},
		Capability: WebhookCapability{
			Type: request.CanonicalType, Title: request.Validation.Display.Title, Summary: request.Validation.Display.Summary,
			Payload: request.CanonicalPayload,
		},
		Options: options, CreatedAt: webhookTime(request.CreatedAt),
		OperatorURL: WebhookOperatorLink(operatorURL, request.ID),
		Untrusted:   WebhookUntrusted{Purpose: request.Purpose},
	}
	if len(request.Validation.AdditionalData) > 0 && json.Valid(request.Validation.AdditionalData) && string(request.Validation.AdditionalData) != "null" {
		described.Capability.AdditionalData = request.Validation.AdditionalData
	}
	if request.ExpiresAt != nil {
		expires := webhookTime(*request.ExpiresAt)
		described.ExpiresAt = &expires
	}
	return described, nil
}

func webhookRelease(operatorURL string, request domain.GrantReleaseRequest) WebhookRelease {
	return WebhookRelease{
		ID: request.ID, GrantID: request.GrantID, AgentID: request.AgentID,
		Service:        WebhookService{ID: request.ServiceID, DisplayName: request.ServiceDisplayName},
		CapabilityType: request.CanonicalType, CreatedAt: webhookTime(request.CreatedAt),
		OperatorURL: WebhookOperatorLink(operatorURL, request.ID),
	}
}

// EncodeWebhookNotification returns the exact bytes that are signed and sent.
func EncodeWebhookNotification(notification WebhookNotification) ([]byte, error) {
	return json.Marshal(notification)
}

// SignWebhook returns the Nebartva-Webhook-Signature value: "v1=" and the
// lowercase hex HMAC-SHA256, keyed with the signing secret's bytes, of the
// decimal Unix timestamp, a period, and the exact body bytes.
//
// A shared-secret HMAC suits third-party receivers. A receiver that is itself
// a Nebartva-protected service should verify the sender's Nebartva service
// identity (a Nebartva-Request attestation) instead; this adapter does not
// send one yet, so such receivers are not supported (see README).
func SignWebhook(secret []byte, timestamp string, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(timestamp))
	mac.Write([]byte{'.'})
	mac.Write(body)
	return "v1=" + hex.EncodeToString(mac.Sum(nil))
}

func (w *Webhook) endpoint(channel domain.Channel) (webhookEndpoint, bool) {
	if channel.Adapter != w.Name() {
		return webhookEndpoint{}, false
	}
	endpoint, ok := w.endpoints[channel.Target]
	return endpoint, ok
}

func (w *Webhook) send(ctx context.Context, endpoint webhookEndpoint, notification WebhookNotification) error {
	body, err := EncodeWebhookNotification(notification)
	if err != nil {
		return ErrDelivery
	}
	timestamp := strconv.FormatInt(w.now().Unix(), 10)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.url, bytes.NewReader(body))
	if err != nil {
		return ErrDelivery
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("User-Agent", "nebartva-webhook/1")
	request.Header.Set(WebhookIDHeader, notification.WebhookID)
	request.Header.Set(WebhookEventHeader, notification.Event)
	request.Header.Set(WebhookTimestampHeader, timestamp)
	request.Header.Set(WebhookSignatureHeader, SignWebhook(endpoint.secret, timestamp, body))
	response, err := w.http.Do(request)
	if err != nil {
		// The error may carry the URL, which can hold a receiver credential.
		return ErrDelivery
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, webhookResponseLimit))
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return ErrDelivery
	}
	return nil
}

// Publish delivers approval.requested. A failure leaves the request pending
// with notification_state "failed"; it stays in the operator inbox and
// maintenance retries it within the request lifetime.
func (w *Webhook) Publish(ctx context.Context, request domain.Request, _ string) (string, error) {
	endpoint, ok := w.endpoint(request.Channel)
	if !ok {
		return "", ErrDelivery
	}
	notification, err := NewWebhookApprovalNotification(request.Channel.Target, endpoint.operatorURL, request)
	if err != nil {
		return "", ErrDelivery
	}
	if err := w.send(ctx, endpoint, notification); err != nil {
		return "", err
	}
	return notification.EventID, nil
}

// Settle delivers approval.settled for a request whose approval.requested was
// delivered, including natural expiry. Like Ikat, a failure is reported after
// the committed decision and is not retried.
func (w *Webhook) Settle(ctx context.Context, request domain.Request, state, actor string) error {
	if request.MessageReference == "" {
		return nil
	}
	endpoint, ok := w.endpoint(request.Channel)
	if !ok {
		return SettlementDeliveryError{State: state}
	}
	notification, err := NewWebhookSettledNotification(request.Channel.Target, endpoint.operatorURL, request, state, actor)
	if err != nil || w.send(ctx, endpoint, notification) != nil {
		return SettlementDeliveryError{State: state}
	}
	return nil
}

func (w *Webhook) PublishRelease(ctx context.Context, request domain.GrantReleaseRequest, _ string) (string, error) {
	endpoint, ok := w.endpoint(request.Channel)
	if !ok || request.ID == "" {
		return "", ErrDelivery
	}
	release := webhookRelease(endpoint.operatorURL, request)
	notification := WebhookNotification{Version: WebhookVersion, EventID: "release:" + request.ID + ":requested", Event: WebhookEventReleaseRequested, WebhookID: request.Channel.Target, Release: &release}
	if err := w.send(ctx, endpoint, notification); err != nil {
		return "", err
	}
	return notification.EventID, nil
}

func (w *Webhook) SettleRelease(ctx context.Context, request domain.GrantReleaseRequest, state, actor string) error {
	if request.MessageReference == "" {
		return nil
	}
	endpoint, ok := w.endpoint(request.Channel)
	if !ok {
		return SettlementDeliveryError{State: state}
	}
	release := webhookRelease(endpoint.operatorURL, request)
	notification := WebhookNotification{Version: WebhookVersion, EventID: "release:" + request.ID + ":settled:" + state, Event: WebhookEventReleaseSettled, WebhookID: request.Channel.Target, Release: &release, Decision: &WebhookDecision{State: state, Actor: actor}}
	if w.send(ctx, endpoint, notification) != nil {
		return SettlementDeliveryError{State: state}
	}
	return nil
}

// ParseInteraction always refuses: approvals are decided in the operator UI.
func (*Webhook) ParseInteraction([]byte) (Interaction, error) { return Interaction{}, ErrInteraction }
