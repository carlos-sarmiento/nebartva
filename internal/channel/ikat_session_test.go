package channel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/coder/websocket"
)

func TestIkatLiveSessionOwnsAndAcknowledgesComponentInteraction(t *testing.T) {
	const botToken = "ikat-token-with-at-least-thirty-two-bytes"
	callbackReceived := make(chan map[string]any, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Token "+botToken {
			t.Errorf("missing Ikat bot authentication")
			http.Error(response, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/api/v1/plugins/ws":
			connection, err := websocket.Accept(response, request, nil)
			if err != nil {
				t.Errorf("accept websocket: %v", err)
				return
			}
			defer connection.CloseNow()
			_, hello, err := connection.Read(request.Context())
			if err != nil {
				t.Errorf("read hello: %v", err)
				return
			}
			var helloEnvelope ikatEnvelope
			if json.Unmarshal(hello, &helloEnvelope) != nil || helloEnvelope.Type != "plugin.session.hello" || helloEnvelope.BotID != "bot-1" {
				t.Errorf("invalid hello: %s", hello)
				return
			}
			accepted := map[string]any{"type": "ikat.session.accepted", "event_id": "accepted-1", "trace_id": "trace-1", "sent_at": time.Now().UTC().Format(time.RFC3339Nano), "bot_id": "bot-1", "future_envelope_field": true, "payload": map[string]any{"session_id": "session-1", "bot_id": "bot-1", "heartbeat_interval_seconds": 30, "future_payload_field": true}}
			if err := connection.Write(request.Context(), websocket.MessageText, mustJSON(t, accepted)); err != nil {
				t.Errorf("write accepted: %v", err)
				return
			}
			metadata := map[string]any{"action": "approve", "request_id": "request-1", "option_index": 0}
			interaction := map[string]any{"interaction_id": "interaction-1", "channel_id": "channel-1", "message_id": "message-1", "user_id": "approver-1", "bot_id": "bot-1", "type": "button", "created_at": time.Now().UTC().Format(time.RFC3339Nano), "command_id": "bot-1", "data": map[string]any{"custom_id": "neb:request-1:nonce-1:approve:0:v1", "component_type": "button", "component_label": "Approve", "component_style": "success", "owner_bot_id": "bot-1", "intended_user_ids": []string{"approver-1"}, "state": "pending", "metadata": metadata}, "component": map[string]any{"type": "button", "custom_id": "neb:request-1:nonce-1:approve:0:v1", "owner_bot_id": "bot-1", "message_id": "message-1", "intended_user_ids": []string{"approver-1"}, "state": "pending", "metadata": metadata}}
			invoked := map[string]any{"type": "ikat.component.invoked", "event_id": "invoked-1", "trace_id": "trace-2", "sent_at": time.Now().UTC().Format(time.RFC3339Nano), "bot_id": "bot-1", "payload": interaction}
			if err := connection.Write(request.Context(), websocket.MessageText, mustJSON(t, invoked)); err != nil {
				t.Errorf("write interaction: %v", err)
			}
			<-request.Context().Done()
		case request.Method == http.MethodPost && request.URL.Path == "/api/v1/interactions/interaction-1/callback":
			var callback map[string]any
			if err := json.NewDecoder(request.Body).Decode(&callback); err != nil {
				t.Errorf("decode callback: %v", err)
				return
			}
			callbackReceived <- callback
			response.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected Ikat request: %s %s", request.Method, request.URL.Path)
			http.NotFound(response, request)
		}
	}))
	defer server.Close()

	adapter, err := NewIkat(config.IkatConfig{BaseURL: server.URL, BotUserID: "bot-1", BotToken: botToken, ApproverUserIDs: []string{"approver-1"}})
	if err != nil {
		t.Fatal(err)
	}
	adapter.http = server.Client()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	result := make(chan error, 1)
	go func() {
		result <- adapter.Run(ctx, func(_ context.Context, body []byte) error {
			interaction, err := adapter.ParseInteraction(body)
			if err != nil {
				return err
			}
			if interaction.InteractionID != "interaction-1" || interaction.RequestID != "request-1" || !interaction.Approve {
				t.Errorf("unexpected interaction: %#v", interaction)
			}
			return nil
		})
	}()

	select {
	case callback := <-callbackReceived:
		if callback["type"] != "update_message" {
			t.Fatalf("unexpected callback: %#v", callback)
		}
		cancel()
	case <-ctx.Done():
		t.Fatal("timed out waiting for interaction callback")
	}
	if err := <-result; err != nil {
		t.Fatalf("live session stopped: %v", err)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestIkatDecisionDeliveryFailureIsANormalUnmentionedMessage(t *testing.T) {
	var posted, callback map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/channels/channel-1/messages/message-1":
			_ = json.NewEncoder(w).Encode(map[string]any{"content": "**Verified agent:** `agent-a`", "author": map[string]string{"id": "bot-1"}})
		case "/api/v1/channels/channel-1/members":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"user": map[string]string{"id": "approver-1"}}, {"user": map[string]string{"id": "agent-1", "username": "agent-a", "type": "bot"}}}})
		case "/api/v1/messages":
			_ = json.NewDecoder(r.Body).Decode(&posted)
		case "/api/v1/interactions/interaction-1/callback":
			_ = json.NewDecoder(r.Body).Decode(&callback)
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	adapter, _ := NewIkat(config.IkatConfig{BaseURL: server.URL, BotUserID: "bot-1", BotToken: "test", ApproverUserIDs: []string{"approver-1"}})
	adapter.http = server.Client()
	err := adapter.respondInteraction(t.Context(), "interaction-1", "channel-1", "message-1", SettlementDeliveryError{State: "approved"})
	if err != nil {
		t.Fatal(err)
	}
	content, _ := posted["content"].(string)
	if strings.Contains(content, "<@") || !strings.Contains(content, "request is approved") || strings.Contains(content, "rejected") {
		t.Fatalf("incorrect result: %s", content)
	}
	if callback["type"] == "system_notice" || callback["type"] == "update_message" {
		t.Fatalf("incorrect failure ack: %#v", callback)
	}
	if _, ok := posted["post_as_bot_id"]; ok {
		t.Fatal("must use authority identity")
	}
}
