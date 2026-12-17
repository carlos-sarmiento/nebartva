package channel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestIkatPublishesAndSettlesNativeApproval(t *testing.T) {
	var posted map[string]any
	server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Token ikat-token-with-at-least-thirty-two-bytes" {
			t.Fatal("missing bot authentication")
		}
		switch {
		case request.Method == http.MethodGet && request.URL.Path == "/api/v1/channels/channel-1/members":
			_ = json.NewEncoder(response).Encode(map[string]any{"items": []map[string]any{{"user": map[string]string{"id": "approver-1"}}, {"user": map[string]string{"id": "agent-1", "username": "agent-a", "type": "bot"}}}})
		case request.Method == http.MethodPost && request.URL.Path == "/api/v1/messages":
			if err := json.NewDecoder(request.Body).Decode(&posted); err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(response).Encode(map[string]string{"id": "message-1"})
		case request.Method == http.MethodPatch && request.URL.Path == "/api/v1/channels/channel-1/messages/message-1":
			_ = json.NewEncoder(response).Encode(map[string]string{"id": "message-1"})
		default:
			t.Fatalf("unexpected Ikat request: %s %s", request.Method, request.URL.Path)
		}
	}))
	defer server.Close()
	adapter, err := NewIkat(config.IkatConfig{BaseURL: server.URL, BotUserID: "bot-1", BotToken: "ikat-token-with-at-least-thirty-two-bytes", ApproverUserIDs: []string{"approver-1"}})
	if err != nil {
		t.Fatal(err)
	}
	adapter.http = server.Client()
	expires := time.Now().Add(time.Hour)
	request := domain.Request{ID: "request-1", AgentID: "agent-a", ServiceDisplayName: "Canary", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"}, Purpose: "test *markup*", Validation: domain.ValidationResponse{RequestedOption: domain.Option{Scope: domain.ScopeAgent, Standing: true}, Display: domain.Display{Title: "Canary", Summary: "Fixed status"}}, ExpiresAt: &expires}
	message, err := adapter.Publish(t.Context(), request, "nonce-1")
	if err != nil || message != "message-1" {
		t.Fatalf("message=%q err=%v", message, err)
	}
	components := posted["components"].([]any)
	firstRow := components[0].(map[string]any)
	firstButton := firstRow["components"].([]any)[0].(map[string]any)
	if firstButton["custom_id"] != "neb:request-1:nonce-1:approve:0:v1" {
		t.Fatalf("button=%#v", firstButton)
	}
	if firstButton["intended_user_ids"].([]any)[0] != "approver-1" {
		t.Fatalf("approver binding=%#v", firstButton)
	}
	if firstButton["expires_at"] == nil {
		t.Fatalf("finite request button has no expiration: %#v", firstButton)
	}
	request.ExpiresAt = nil
	nonExpiringButton := approvalComponents(request, "nonce-1", false, "pending")[0]["components"].([]map[string]any)[0]
	if _, present := nonExpiringButton["expires_at"]; present {
		t.Fatalf("non-expiring request button has an expiration: %#v", nonExpiringButton)
	}
	request.ExpiresAt = &expires
	if posted["notification_text"] != "Agent-a needs approval for Canary: “test *markup*”" {
		t.Fatalf("notification_text=%#v", posted["notification_text"])
	}
	if strings.Contains(posted["content"].(string), "<@") {
		t.Fatal("approval must not mention requesting agent")
	}
	request.MessageReference = message
	if err := adapter.Settle(t.Context(), request, "approved", "approver-1"); err != nil {
		t.Fatal(err)
	}
	if posted["client_send_id"] != "nebartva:request-1:result:approved" || strings.Contains(posted["content"].(string), "<@") {
		t.Fatalf("missing normal unmentioned result: %#v", posted)
	}
	if _, ok := posted["post_as_bot_id"]; ok {
		t.Fatal("must not impersonate requesting agent")
	}
}

func TestIkatExpiryUpdatesCardWithoutPostingMessage(t *testing.T) {
	for _, patchStatus := range []int{http.StatusOK, http.StatusInternalServerError} {
		t.Run(http.StatusText(patchStatus), func(t *testing.T) {
			patches, posts := 0, 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
				switch {
				case request.Method == http.MethodGet && request.URL.Path == "/api/v1/channels/channel-1/members":
					_ = json.NewEncoder(response).Encode(map[string]any{"items": []map[string]any{{"user": map[string]string{"id": "approver-1"}}}})
				case request.Method == http.MethodPatch && request.URL.Path == "/api/v1/channels/channel-1/messages/message-1":
					patches++
					var payload struct {
						Content    string `json:"content"`
						Components []struct {
							Components []struct {
								Disabled bool   `json:"disabled"`
								State    string `json:"state"`
							} `json:"components"`
						} `json:"components"`
					}
					if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
						t.Error(err)
					}
					if !strings.Contains(payload.Content, "expired") || len(payload.Components) == 0 {
						t.Errorf("missing expired card: %#v", payload)
					}
					for _, row := range payload.Components {
						for _, button := range row.Components {
							if !button.Disabled || button.State != "expired" {
								t.Errorf("unsettled button: %#v", button)
							}
						}
					}
					response.WriteHeader(patchStatus)
				case request.Method == http.MethodPost:
					posts++
					response.WriteHeader(http.StatusOK)
				default:
					t.Errorf("unexpected Ikat request: %s %s", request.Method, request.URL.Path)
					response.WriteHeader(http.StatusNotFound)
				}
			}))
			defer server.Close()
			adapter, err := NewIkat(config.IkatConfig{BaseURL: server.URL, ApproverUserIDs: []string{"approver-1"}})
			if err != nil {
				t.Fatal(err)
			}
			adapter.http = server.Client()
			request := domain.Request{ID: "request-1", MessageReference: "message-1", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"}}
			err = adapter.Settle(t.Context(), request, "expired", "system")
			if (err != nil) != (patchStatus != http.StatusOK) {
				t.Fatalf("settle error=%v for HTTP %d", err, patchStatus)
			}
			if patches != 1 || posts != 0 {
				t.Fatalf("expiry made %d card updates and %d new messages", patches, posts)
			}
		})
	}
}

func TestIkatInteractionRequiresConfiguredActorAndOwnership(t *testing.T) {
	adapter, err := NewIkat(config.IkatConfig{BaseURL: "https://ikat.example.test", BotUserID: "bot-1", BotToken: "ikat-token-with-at-least-thirty-two-bytes", ApproverUserIDs: []string{"approver-1"}})
	if err != nil {
		t.Fatal(err)
	}
	metadata := map[string]any{"action": "approve", "request_id": "request-1", "option_index": 2}
	event := map[string]any{"interaction_id": "interaction-1", "channel_id": "channel-1", "message_id": "message-1", "user_id": "approver-1", "bot_id": "bot-1", "type": "button", "created_at": "2026-08-28T00:00:00Z", "command_id": "bot-1", "data": map[string]any{"custom_id": "neb:request-1:nonce-1:approve:2:v1", "component_type": "button", "component_label": "Approve", "component_style": "success", "owner_bot_id": "bot-1", "intended_user_ids": []string{"approver-1"}, "expires_at": "2026-08-28T01:00:00Z", "state": "pending", "metadata": metadata}, "component": map[string]any{"type": "button", "custom_id": "neb:request-1:nonce-1:approve:2:v1", "owner_bot_id": "bot-1", "message_id": "message-1", "intended_user_ids": []string{"approver-1"}, "expires_at": "2026-08-28T01:00:00Z", "state": "pending", "metadata": metadata}}
	body, _ := json.Marshal(event)
	interaction, err := adapter.ParseInteraction(body)
	if err != nil {
		t.Fatal(err)
	}
	if interaction.RequestID != "request-1" || interaction.OptionIndex != 2 || !interaction.Approve {
		t.Fatalf("interaction=%#v", interaction)
	}
	event["user_id"] = "intruder"
	body, _ = json.Marshal(event)
	if _, err := adapter.ParseInteraction(body); err != ErrActor {
		t.Fatalf("intruder error=%v", err)
	}
	event["user_id"] = "approver-1"
	component := event["component"].(map[string]any)
	component["metadata"] = map[string]any{"action": "deny", "request_id": "request-1", "option_index": 2}
	body, _ = json.Marshal(event)
	if _, err := adapter.ParseInteraction(body); err != ErrInteraction {
		t.Fatalf("metadata mismatch error=%v", err)
	}
	component["metadata"] = metadata
	component["disabled"] = true
	body, _ = json.Marshal(event)
	if _, err := adapter.ParseInteraction(body); err != ErrInteraction {
		t.Fatalf("disabled component error=%v", err)
	}
	component["disabled"] = false
	component["state"] = "settled"
	body, _ = json.Marshal(event)
	if _, err := adapter.ParseInteraction(body); err != ErrInteraction {
		t.Fatalf("settled component error=%v", err)
	}
	component["state"] = "pending"
	event["future_harmless_field"] = true
	body, _ = json.Marshal(event)
	if _, err := adapter.ParseInteraction(body); err != nil {
		t.Fatalf("forward-compatible field error=%v", err)
	}
}

func TestIkatJoinsApprovalChannelBeforePublishing(t *testing.T) {
	for _, tc := range []struct {
		name                                    string
		initialStatus, joinStatus, memberStatus int
		approver, wantPublished                 bool
	}{
		{"public channel", 403, 200, 200, true, true},
		{"private channel with admin token", 403, 200, 200, true, true},
		{"insufficient membership permissions", 403, 403, 200, true, false},
		{"join server failure", 403, 500, 200, true, false},
		{"membership still denied", 403, 200, 403, true, false},
		{"approver absent", 403, 200, 200, false, false},
		{"invalid credential", 401, 200, 200, true, false},
		{"missing channel", 404, 200, 200, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reads, joins, posts := 0, 0, 0
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Token test-token" {
					t.Error("missing authentication")
				}
				switch {
				case r.Method == http.MethodGet && r.URL.Path == "/api/v1/channels/channel-1/members":
					reads++
					if reads == 1 {
						w.WriteHeader(tc.initialStatus)
						return
					}
					if joins != 1 {
						t.Error("membership retried before join")
					}
					w.WriteHeader(tc.memberStatus)
					items := []map[string]any{{"user": map[string]string{"id": "agent-1", "username": "agent-a", "type": "bot"}}}
					if tc.approver {
						items = append(items, map[string]any{"user": map[string]string{"id": "approver-1"}})
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"items": items})
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/channels/channel-1/members":
					var payload struct {
						UserIDs []string `json:"user_ids"`
					}
					if err := json.NewDecoder(r.Body).Decode(&payload); err != nil || len(payload.UserIDs) != 1 || payload.UserIDs[0] != "bot-1" {
						t.Error("must add only the authority bot")
					}
					joins++
					w.WriteHeader(tc.joinStatus)
				case r.Method == http.MethodPost && r.URL.Path == "/api/v1/messages":
					posts++
					if reads != 2 {
						t.Error("published without rechecking membership")
					}
					_ = json.NewEncoder(w).Encode(map[string]string{"id": "message-1"})
				default:
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer server.Close()
			adapter, err := NewIkat(config.IkatConfig{BaseURL: server.URL, BotUserID: "bot-1", BotToken: "test-token", ApproverUserIDs: []string{"approver-1"}})
			if err != nil {
				t.Fatal(err)
			}
			adapter.http = server.Client()
			_, err = adapter.Publish(t.Context(), domain.Request{ID: "request-1", AgentID: "agent-a", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"}}, "nonce-1")
			if (err == nil) != tc.wantPublished || (posts == 1) != tc.wantPublished {
				t.Fatalf("err=%v posts=%d", err, posts)
			}
			if tc.initialStatus != 403 && joins != 0 {
				t.Fatal("joined on unrelated failure")
			}
		})
	}
}

func TestIkatPublishesStandingReleaseApproval(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/channels/channel-1/members":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{{"user": map[string]string{"id": "approver-1"}}}})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/messages":
			var payload struct {
				Content    string `json:"content"`
				Components []struct {
					Components []struct {
						Label    string `json:"label"`
						CustomID string `json:"custom_id"`
					} `json:"components"`
				} `json:"components"`
			}
			if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(payload.Content, "Grant release approval") || !strings.Contains(payload.Content, "grant-1") || len(payload.Components) != 1 || len(payload.Components[0].Components) != 2 {
				t.Fatalf("release payload=%#v", payload)
			}
			if payload.Components[0].Components[0].Label != "Approve release" || payload.Components[0].Components[0].CustomID != "neb:release-1:nonce-1:approve:0:v1" || payload.Components[0].Components[1].Label != "Keep grant" {
				t.Fatalf("release buttons=%#v", payload.Components[0].Components)
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"id": "release-message-1"})
		default:
			t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
		}
	}))
	defer server.Close()
	adapter, err := NewIkat(config.IkatConfig{BaseURL: server.URL, BotUserID: "bot-1", BotToken: "test-token", ApproverUserIDs: []string{"approver-1"}})
	if err != nil {
		t.Fatal(err)
	}
	adapter.http = server.Client()
	messageID, err := adapter.PublishRelease(t.Context(), domain.GrantReleaseRequest{ID: "release-1", GrantID: "grant-1", AgentID: "agent-a", ServiceDisplayName: "Canary", CanonicalType: "canary.read", Channel: domain.Channel{Adapter: "ikat", Target: "channel-1"}}, "nonce-1")
	if err != nil || messageID != "release-message-1" {
		t.Fatalf("message=%q err=%v", messageID, err)
	}
}

func TestApprovalContentTableEscapesUntrustedCells(t *testing.T) {
	request := domain.Request{
		AgentID:            "agent-1",
		ServiceDisplayName: "Service | name",
		Purpose:            "first\r\n| injected |\n<@agent> *bold*",
	}
	content := approvalContent(request)
	lines := strings.Split(content, "\n")
	if len(lines) < 12 {
		t.Fatalf("request must contain a table and YAML parameters: %q", content)
	}
	width := len([]rune(lines[2]))
	for _, line := range lines[2:8] {
		if !strings.HasPrefix(line, "| ") || !strings.HasSuffix(line, " |") || len([]rune(line)) != width {
			t.Fatalf("unaligned table row: %q", line)
		}
	}
	for _, want := range []string{"Service \\| name", "first \\| injected \\| ‹@agent› \\*bold\\*", "Verified agent", "Purpose (untrusted)", "Parameters (YAML)"} {
		if !strings.Contains(content, want) {
			t.Errorf("missing escaped field %q in %q", want, content)
		}
	}
	if strings.Contains(content, "<@") {
		t.Fatal("request must not mention an agent")
	}
}

func TestApprovalShowsCanonicalGrantParameters(t *testing.T) {
	request := domain.Request{
		CanonicalType:    "ssh.connect",
		CanonicalPayload: json.RawMessage(`{"host":"production.example","sudo":true,"ports":[22],"limit":9007199254740993,"options":{"user":"root"}}`),
		RawPayload:       json.RawMessage(`{"host":"different.example"}`),
		Validation: domain.ValidationResponse{
			AdditionalData: json.RawMessage(`{"account_owner":"Operations","risk":{"score":7}}`),
			Display:        domain.Display{Summary: "Friendly summary"},
		},
	}
	for _, content := range []string{approvalContent(request), settledContent(request, "approved", "owner")} {
		for _, want := range []string{"ssh.connect", "**Parameters (YAML)**", "```yaml\nhost: production.example", "sudo: true", "ports:\n    - 22", "limit: 9007199254740993", "options:\n    user: root", "**Additional data (service-provided, not part of grant)**", "account_owner: Operations", "risk:\n    score: 7"} {
			if !strings.Contains(content, want) {
				t.Errorf("missing %q in %s", want, content)
			}
		}
		for _, unwanted := range []string{"Friendly summary", "different.example", "Requested", "Expires"} {
			if strings.Contains(content, unwanted) {
				t.Errorf("unexpected %q in %s", unwanted, content)
			}
		}
	}
}

func TestApprovalOmitsAbsentAdditionalData(t *testing.T) {
	content := approvalContent(domain.Request{CanonicalPayload: json.RawMessage(`{}`)})
	if strings.Contains(content, "Additional data") {
		t.Fatalf("optional additional data rendered when absent: %s", content)
	}
}

func TestGrantParametersYAMLPreservesLiteralValues(t *testing.T) {
	payload, _ := json.Marshal(map[string]string{"value": "<@agent> | ` **bold**\nnext", "text": "true"})
	content := grantParametersYAML(payload)
	if !strings.Contains(content, `text: "true"`) || !strings.Contains(content, "value: |-\n") || !strings.Contains(content, "    next") {
		t.Fatalf("literal values not preserved: %q", content)
	}
}

func TestApprovalParametersUseSafeDynamicYAMLFence(t *testing.T) {
	content := approvalContent(domain.Request{CanonicalPayload: json.RawMessage("{\"value\":\"```\\n<@agent>\"}")})
	if !strings.Contains(content, "````yaml\n") || !strings.Contains(content, "\n````") {
		t.Fatalf("parameters can close YAML fence: %q", content)
	}
}

func TestApprovalNotificationTextNamesAgentAndPurpose(t *testing.T) {
	request := domain.Request{AgentID: "agent-b", ServiceDisplayName: "Inventory", CanonicalType: "inventory.read"}
	if got := approvalNotificationText(request); got != "Agent-b needs approval for Inventory: inventory.read" {
		t.Fatalf("without purpose: %q", got)
	}
	request.Purpose = "check   the\nstock count " + strings.Repeat("x", 400)
	got := approvalNotificationText(request)
	if !strings.HasPrefix(got, "Agent-b needs approval for Inventory: “check the stock count x") || len([]rune(got)) != notificationTextLimit || !strings.HasSuffix(got, "…”") {
		t.Fatalf("long purpose: %q", got)
	}
	release := domain.GrantReleaseRequest{AgentID: "agent-a", ServiceDisplayName: "Ilekun"}
	if got := releaseNotificationText(release); got != "Agent-a asks to release its Ilekun grant" {
		t.Fatalf("release: %q", got)
	}
}
