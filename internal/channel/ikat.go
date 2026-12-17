package channel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

var (
	ErrDelivery    = errors.New("channel_delivery_failed")
	ErrInteraction = errors.New("channel_interaction_invalid")
	ErrActor       = errors.New("channel_actor_denied")
)

type ikatHTTPError struct{ status int }

func (e ikatHTTPError) Error() string {
	return fmt.Sprintf("ikat returned HTTP %d", e.status)
}

type Ikat struct {
	baseURL   *url.URL
	botUserID string
	token     string
	// approvers is swapped whole when the operator policy changes.
	approvers atomic.Pointer[map[string]bool]
	http      *http.Client
}

func NewIkat(cfg config.IkatConfig) (*Ikat, error) {
	base, err := url.Parse(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	adapter := &Ikat{baseURL: base, botUserID: cfg.BotUserID, token: cfg.BotToken.Value(), http: &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}}
	adapter.SetApprovers(cfg.ApproverUserIDs)
	return adapter, nil
}

// SetApprovers replaces the Ikat users who may decide requests. Cards already
// posted keep the approvers they were sent to; decisions are checked against
// the current set.
func (i *Ikat) SetApprovers(ids []string) {
	approvers := make(map[string]bool, len(ids))
	for _, id := range ids {
		approvers[id] = true
	}
	i.approvers.Store(&approvers)
}

func (i *Ikat) approverSet() map[string]bool { return *i.approvers.Load() }

func (i *Ikat) Name() string { return "ikat" }

func (i *Ikat) Publish(ctx context.Context, request domain.Request, nonce string) (string, error) {
	if request.Channel.Adapter != i.Name() || request.Channel.Target == "" {
		return "", ErrDelivery
	}
	if err := i.validateTarget(ctx, request.Channel.Target); err != nil {
		return "", err
	}
	content := approvalContent(request)
	components := approvalComponents(request, nonce, false, "")
	i.normalizeComponents(components)
	payload := map[string]any{
		"channel_id":     request.Channel.Target,
		"content":        content,
		"components":     components,
		"client_send_id": "nebartva:" + request.ID,
		// The push shows this line instead of the card's table.
		"notification_text": approvalNotificationText(request),
	}
	var response struct {
		ID string `json:"id"`
	}
	if err := i.doJSON(ctx, http.MethodPost, "/api/v1/messages", payload, &response); err != nil || response.ID == "" {
		return "", ErrDelivery
	}
	return response.ID, nil
}

func (i *Ikat) PublishRelease(ctx context.Context, request domain.GrantReleaseRequest, nonce string) (string, error) {
	if request.Channel.Adapter != i.Name() || request.Channel.Target == "" {
		return "", ErrDelivery
	}
	if err := i.validateTarget(ctx, request.Channel.Target); err != nil {
		return "", err
	}
	components := releaseComponents(request, nonce, false, "")
	i.normalizeComponents(components)
	payload := map[string]any{"channel_id": request.Channel.Target, "content": releaseContent(request), "components": components, "client_send_id": "nebartva:release:" + request.ID, "notification_text": releaseNotificationText(request)}
	var response struct {
		ID string `json:"id"`
	}
	if err := i.doJSON(ctx, http.MethodPost, "/api/v1/messages", payload, &response); err != nil || response.ID == "" {
		return "", ErrDelivery
	}
	return response.ID, nil
}

// SettlementDeliveryError reports a notification failure after the decision
// has already been committed. It must never be described as a denied grant.
type SettlementDeliveryError struct{ State string }

func (e SettlementDeliveryError) Error() string { return "decision_recorded_notification_failed" }

func (i *Ikat) Settle(ctx context.Context, request domain.Request, state, actor string) error {
	if request.MessageReference == "" {
		return nil
	}
	if err := i.validateTarget(ctx, request.Channel.Target); err != nil {
		return SettlementDeliveryError{State: state}
	}
	components := approvalComponents(request, "settled", true, state)
	i.normalizeComponents(components)
	content := settledContent(request, state, actor)
	payload := map[string]any{"content": content, "components": components}
	path := "/api/v1/channels/" + url.PathEscape(request.Channel.Target) + "/messages/" + url.PathEscape(request.MessageReference)
	patchErr := i.doJSON(ctx, http.MethodPatch, path, payload, nil)
	// Natural expiry only updates the card; a new message would wake an agent
	// that may have finished its work long ago.
	if state == "expired" {
		if patchErr != nil {
			return SettlementDeliveryError{State: state}
		}
		return nil
	}
	// A separate normal message delivers the result through ordinary channel
	// routing. Editing the original card alone does not deliver a new message.
	result := map[string]any{
		"channel_id":     request.Channel.Target,
		"content":        "**Capability request " + safe(state) + "**\n\n**Request:** `" + safe(request.ID) + "`\n**Service:** " + safe(request.ServiceDisplayName) + "\n**Decision by:** `" + safe(actor) + "`",
		"client_send_id": "nebartva:" + request.ID + ":result:" + state,
	}
	postErr := i.doJSON(ctx, http.MethodPost, "/api/v1/messages", result, nil)
	if patchErr != nil || postErr != nil {
		return SettlementDeliveryError{State: state}
	}
	return nil
}

func (i *Ikat) SettleRelease(ctx context.Context, request domain.GrantReleaseRequest, state, actor string) error {
	if request.MessageReference == "" {
		return nil
	}
	if err := i.validateTarget(ctx, request.Channel.Target); err != nil {
		return SettlementDeliveryError{State: state}
	}
	components := releaseComponents(request, "settled", true, state)
	i.normalizeComponents(components)
	content := releaseContent(request) + fmt.Sprintf("\n\n**Decision:** %s by `%s`", safe(state), safe(actor))
	path := "/api/v1/channels/" + url.PathEscape(request.Channel.Target) + "/messages/" + url.PathEscape(request.MessageReference)
	patchErr := i.doJSON(ctx, http.MethodPatch, path, map[string]any{"content": content, "components": components}, nil)
	result := map[string]any{"channel_id": request.Channel.Target, "content": "**Grant release " + safe(state) + "**\n\n**Grant:** `" + safe(request.GrantID) + "`\n**Service:** " + safe(request.ServiceDisplayName) + "\n**Decision by:** `" + safe(actor) + "`", "client_send_id": "nebartva:release:" + request.ID + ":result:" + state}
	postErr := i.doJSON(ctx, http.MethodPost, "/api/v1/messages", result, nil)
	if patchErr != nil || postErr != nil {
		return SettlementDeliveryError{State: state}
	}
	return nil
}

func (i *Ikat) ParseInteraction(body []byte) (Interaction, error) {
	if len(body) == 0 || len(body) > 64*1024 {
		return Interaction{}, ErrInteraction
	}
	var event struct {
		InteractionID string `json:"interaction_id"`
		Token         string `json:"token,omitempty"`
		ChannelID     string `json:"channel_id"`
		MessageID     string `json:"message_id"`
		UserID        string `json:"user_id"`
		BotID         string `json:"bot_id"`
		Type          string `json:"type"`
		Data          struct {
			CustomID        string         `json:"custom_id"`
			ComponentType   string         `json:"component_type"`
			ComponentLabel  string         `json:"component_label"`
			ComponentStyle  string         `json:"component_style"`
			OwnerBotID      string         `json:"owner_bot_id"`
			IntendedUserIDs []string       `json:"intended_user_ids"`
			ExpiresAt       string         `json:"expires_at"`
			State           string         `json:"state"`
			Metadata        map[string]any `json:"metadata"`
		} `json:"data"`
		Component struct {
			Type            string         `json:"type"`
			CustomID        string         `json:"custom_id"`
			OwnerBotID      string         `json:"owner_bot_id"`
			MessageID       string         `json:"message_id"`
			IntendedUserIDs []string       `json:"intended_user_ids"`
			ExpiresAt       string         `json:"expires_at,omitempty"`
			State           string         `json:"state,omitempty"`
			Disabled        bool           `json:"disabled,omitempty"`
			DisabledReason  string         `json:"disabled_reason,omitempty"`
			Metadata        map[string]any `json:"metadata"`
		} `json:"component"`
		CreatedAt string `json:"created_at"`
		CommandID string `json:"command_id"`
	}
	if err := json.Unmarshal(body, &event); err != nil || event.InteractionID == "" || event.Type != "button" || event.UserID == "" || event.ChannelID == "" || event.MessageID == "" || event.BotID != i.botUserID || event.Data.OwnerBotID != i.botUserID || event.Component.OwnerBotID != i.botUserID || event.Data.ComponentType != "button" || event.Component.Type != "button" || event.Data.State != "pending" || event.Component.State != "pending" || event.Component.Disabled || event.Component.MessageID != event.MessageID || event.Component.CustomID != event.Data.CustomID || !reflect.DeepEqual(event.Component.Metadata, event.Data.Metadata) || !contains(event.Data.IntendedUserIDs, event.UserID) || !contains(event.Component.IntendedUserIDs, event.UserID) || !i.approverSet()[event.UserID] {
		if event.UserID != "" && !i.approverSet()[event.UserID] {
			return Interaction{}, ErrActor
		}
		return Interaction{}, ErrInteraction
	}
	parts := strings.Split(event.Data.CustomID, ":")
	if len(parts) != 6 || parts[0] != "neb" || parts[1] == "" || parts[2] == "" {
		return Interaction{}, ErrInteraction
	}
	interaction := Interaction{InteractionID: event.InteractionID, RequestID: parts[1], Nonce: parts[2], ActorID: event.UserID, ChannelTarget: event.ChannelID, MessageReference: event.MessageID}
	switch parts[3] {
	case "approve":
		interaction.Approve = true
		index, err := strconv.Atoi(parts[4])
		metadataIndex, metadataIndexOK := numberAsInt(event.Data.Metadata["option_index"])
		if err != nil || index < 0 || !metadataIndexOK || metadataIndex != index {
			return Interaction{}, ErrInteraction
		}
		interaction.OptionIndex = index
	case "deny":
		interaction.Approve = false
		interaction.OptionIndex = 0
	default:
		return Interaction{}, ErrInteraction
	}
	if parts[5] != "v1" {
		return Interaction{}, ErrInteraction
	}
	if event.Data.Metadata["request_id"] != parts[1] || event.Data.Metadata["action"] != parts[3] {
		return Interaction{}, ErrInteraction
	}
	return interaction, nil
}

func contains(values []string, expected string) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func numberAsInt(value any) (int, bool) {
	number, ok := value.(float64)
	if !ok || number < 0 || number != float64(int(number)) {
		return 0, false
	}
	return int(number), true
}

func (i *Ikat) validateTarget(ctx context.Context, target string) error {
	var members struct {
		Items []struct {
			User struct {
				ID string `json:"id"`
			} `json:"user"`
		} `json:"items"`
	}
	path := "/api/v1/channels/" + url.PathEscape(target)
	if err := i.doJSON(ctx, http.MethodGet, path+"/members", nil, &members); err != nil {
		var status ikatHTTPError
		if !errors.As(err, &status) || status.status != http.StatusForbidden {
			return ErrDelivery
		}
		// The authority bot adds only itself to the verified approval destination.
		// Ikat requires an admin token for private-channel membership changes.
		payload := map[string]any{"user_ids": []string{i.botUserID}}
		if err := i.doJSON(ctx, http.MethodPost, path+"/members", payload, nil); err != nil {
			return ErrDelivery
		}
		if err := i.doJSON(ctx, http.MethodGet, path+"/members", nil, &members); err != nil {
			return ErrDelivery
		}
	}
	available := map[string]bool{}
	for _, member := range members.Items {
		available[member.User.ID] = true
	}
	for approver := range i.approverSet() {
		if available[approver] {
			return nil
		}
	}
	return ErrDelivery
}

func (i *Ikat) doJSON(ctx context.Context, method, path string, payload any, destination any) error {
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(encoded)
	}
	endpoint := *i.baseURL
	endpoint.Path = strings.TrimRight(i.baseURL.Path, "/") + path
	request, err := http.NewRequestWithContext(ctx, method, endpoint.String(), body)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Token "+i.token)
	request.Header.Set("Accept", "application/json")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := i.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return ikatHTTPError{status: response.StatusCode}
	}
	if destination == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64*1024))
		return nil
	}
	decoder := json.NewDecoder(io.LimitReader(response.Body, 64*1024))
	return decoder.Decode(destination)
}

func approvalContent(request domain.Request) string {
	rows := [][2]string{
		{"Field", "Value"},
		{"Verified agent", request.AgentID},
		{"Service", request.ServiceDisplayName},
		{"Capability", request.CanonicalType},
		{"Purpose (untrusted)", request.Purpose},
	}
	widths := [2]int{3, 3}
	for i := range rows {
		for j := range rows[i] {
			rows[i][j] = safe(strings.Join(strings.Fields(rows[i][j]), " "))
			if width := len([]rune(rows[i][j])); width > widths[j] {
				widths[j] = width
			}
		}
	}
	var content strings.Builder
	content.WriteString("**Capability approval**\n\n")
	for i, row := range rows {
		if i > 0 {
			content.WriteByte('\n')
		}
		fmt.Fprintf(&content, "| %-*s | %-*s |", widths[0], row[0], widths[1], row[1])
		if i == 0 {
			fmt.Fprintf(&content, "\n| %s | %s |", strings.Repeat("-", widths[0]), strings.Repeat("-", widths[1]))
		}
	}
	writeYAMLSection(&content, "Parameters (YAML)", grantParametersYAML(request.CanonicalPayload))
	if len(request.Validation.AdditionalData) > 0 {
		writeYAMLSection(&content, "Additional data (service-provided, not part of grant)", additionalDataYAML(request.Validation.AdditionalData))
	}
	return content.String()
}

// notificationTextLimit is Ikat's cap on a message's notification_text.
const notificationTextLimit = 300

// approvalNotificationText is the one line a phone shows for an approval
// card: which agent is asking, for which service, and what for. The card's own
// content is a table that reads as noise in a notification.
//
// The purpose is the agent's own, unverified words (the card labels it
// "untrusted"), so it is quoted to set it apart from the verified agent and
// service names. Without a purpose, the verified capability stands unquoted.
func approvalNotificationText(request domain.Request) string {
	text := agentName(request.AgentID) + " needs approval for " + oneLine(request.ServiceDisplayName)
	if purpose := oneLine(request.Purpose); purpose != "" {
		// Cut the purpose itself so the closing quote always survives.
		room := notificationTextLimit - len([]rune(text)) - len([]rune(": “”"))
		return text + ": “" + truncateRunes(purpose, max(room, 1)) + "”"
	}
	if capability := oneLine(request.CanonicalType); capability != "" {
		text += ": " + capability
	}
	return truncateRunes(text, notificationTextLimit)
}

func releaseNotificationText(request domain.GrantReleaseRequest) string {
	return truncateRunes(agentName(request.AgentID)+" asks to release its "+oneLine(request.ServiceDisplayName)+" grant", notificationTextLimit)
}

// agentName turns a verified agent id ("agent-a") into the name people see.
func agentName(agentID string) string {
	name := oneLine(agentID)
	if name == "" {
		return "An agent"
	}
	runes := []rune(name)
	return strings.ToUpper(string(runes[0])) + string(runes[1:])
}

func oneLine(value string) string { return strings.Join(strings.Fields(value), " ") }

func truncateRunes(value string, limit int) string {
	runes := []rune(value)
	if len(runes) <= limit {
		return value
	}
	return strings.TrimRight(string(runes[:limit-1]), " ") + "…"
}

func writeYAMLSection(content *strings.Builder, title, value string) {
	fence := "```"
	for strings.Contains(value, fence) {
		fence += "`"
	}
	content.WriteString("\n\n**" + title + "**\n\n")
	content.WriteString(fence + "yaml\n" + value + "\n" + fence)
}

// Block YAML keeps the parameters distinct from the JSON transport used by
// the API and makes nested grant data readable in the approval message.
func grantParametersYAML(payload json.RawMessage) string {
	return blockYAML(payload, "Unavailable (invalid grant parameters)")
}

func additionalDataYAML(payload json.RawMessage) string {
	return blockYAML(payload, "Unavailable (invalid additional data)")
}

func blockYAML(payload json.RawMessage, unavailable string) string {
	var node yaml.Node
	if !json.Valid(payload) || yaml.Unmarshal(payload, &node) != nil {
		return unavailable
	}
	var useBlockStyle func(*yaml.Node)
	useBlockStyle = func(n *yaml.Node) {
		n.Style = 0
		for _, child := range n.Content {
			useBlockStyle(child)
		}
	}
	useBlockStyle(&node)
	encoded, err := yaml.Marshal(&node)
	if err != nil {
		return unavailable
	}
	return strings.TrimSuffix(string(encoded), "\n")
}

func settledContent(request domain.Request, state, actor string) string {
	return approvalContent(request) + fmt.Sprintf("\n\n**Decision:** %s by `%s`", safe(state), safe(actor))
}

func releaseContent(request domain.GrantReleaseRequest) string {
	return "**Grant release approval**\n\n**Verified agent:** `" + safe(request.AgentID) + "`\n**Service:** " + safe(request.ServiceDisplayName) + "\n**Capability:** `" + safe(request.CanonicalType) + "`\n**Grant:** `" + safe(request.GrantID) + "`\n\nThe agent requested that this grant be released. Approve to revoke it, or keep the grant active."
}

func releaseComponents(request domain.GrantReleaseRequest, nonce string, disabled bool, state string) []map[string]any {
	button := func(action, label, style string) map[string]any {
		return map[string]any{
			"type": "button", "style": style, "label": label,
			"custom_id": fmt.Sprintf("neb:%s:%s:%s:0:v1", request.ID, nonce, action), "intended_user_ids": configuredApproverIDsPlaceholder(),
			"disabled": disabled, "state": componentState(disabled, state), "disabled_reason": disabledReason(disabled, state),
			"metadata": map[string]any{"response_mode": "plugin_managed", "action": action, "request_id": request.ID, "option_index": 0},
		}
	}
	return []map[string]any{{"type": "action_row", "components": []map[string]any{button("approve", "Approve release", "danger"), button("deny", "Keep grant", "secondary")}}}
}

func approvalComponents(request domain.Request, nonce string, disabled bool, state string) []map[string]any {
	options := append([]domain.Option{request.Validation.RequestedOption}, request.Validation.ApprovalOptions...)
	buttons := make([]map[string]any, 0, len(options)+1)
	for index, option := range options {
		label := "Approve · " + optionLabel(option)
		if len(label) > 80 {
			label = label[:80]
		}
		button := map[string]any{
			"type": "button", "style": "success", "label": label,
			"custom_id":         fmt.Sprintf("neb:%s:%s:approve:%d:v1", request.ID, nonce, index),
			"intended_user_ids": configuredApproverIDsPlaceholder(),
			"disabled":          disabled, "state": componentState(disabled, state), "disabled_reason": disabledReason(disabled, state),
			"metadata": map[string]any{"response_mode": "plugin_managed", "action": "approve", "request_id": request.ID, "option_index": index},
		}
		if request.ExpiresAt != nil {
			button["expires_at"] = request.ExpiresAt.UTC().Format(time.RFC3339)
		}
		buttons = append(buttons, button)
	}
	deny := map[string]any{
		"type": "button", "style": "danger", "label": "Deny",
		"custom_id":         fmt.Sprintf("neb:%s:%s:deny:0:v1", request.ID, nonce),
		"intended_user_ids": configuredApproverIDsPlaceholder(),
		"disabled":          disabled, "state": componentState(disabled, state), "disabled_reason": disabledReason(disabled, state),
		"metadata": map[string]any{"response_mode": "plugin_managed", "action": "deny", "request_id": request.ID},
	}
	if request.ExpiresAt != nil {
		deny["expires_at"] = request.ExpiresAt.UTC().Format(time.RFC3339)
	}
	buttons = append(buttons, deny)
	rows := []map[string]any{}
	for len(buttons) > 0 {
		count := min(5, len(buttons))
		rows = append(rows, map[string]any{"type": "action_row", "components": buttons[:count]})
		buttons = buttons[count:]
	}
	return rows
}

// The concrete approver list is injected on the adapter instance before publication.
// This placeholder is replaced by normalizeComponents.
func configuredApproverIDsPlaceholder() []string { return []string{"__configured__"} }

func (i *Ikat) normalizeComponents(components []map[string]any) {
	ids := make([]string, 0, len(i.approverSet()))
	for id := range i.approverSet() {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, row := range components {
		for _, component := range row["components"].([]map[string]any) {
			component["intended_user_ids"] = ids
		}
	}
}

func optionLabel(option domain.Option) string {
	if option.Standing {
		return "standing agent access"
	}
	if option.TTLSeconds == nil {
		return string(option.Scope)
	}
	if option.Label != "" {
		return option.Label
	}
	return fmt.Sprintf("%s · %s", option.Scope, (time.Duration(*option.TTLSeconds) * time.Second).String())
}

func componentState(disabled bool, state string) string {
	if !disabled {
		return "pending"
	}
	if state == "approved" || state == "denied" || state == "expired" || state == "cancelled" {
		return state
	}
	return "handled"
}

func disabledReason(disabled bool, state string) string {
	if !disabled {
		return ""
	}
	if state == "" {
		return "Settled"
	}
	return strings.ToUpper(state[:1]) + state[1:]
}

func safe(value string) string {
	replacer := strings.NewReplacer("\\", "\\\\", "`", "ˋ", "<", "‹", ">", "›", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "~", "\\~", "|", "\\|")
	value = replacer.Replace(value)
	return value
}
