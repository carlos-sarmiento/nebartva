package channel

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const (
	ikatMaximumFrameBytes = 128 * 1024
	ikatHandshakeTimeout  = 15 * time.Second
	ikatCallbackTimeout   = 10 * time.Second
)

type ikatEnvelope struct {
	Type    string          `json:"type"`
	EventID string          `json:"event_id"`
	TraceID string          `json:"trace_id"`
	SentAt  string          `json:"sent_at"`
	BotID   string          `json:"bot_id"`
	Payload json.RawMessage `json:"payload"`
}

type ikatAccepted struct {
	SessionID                string `json:"session_id"`
	BotID                    string `json:"bot_id"`
	HeartbeatIntervalSeconds int    `json:"heartbeat_interval_seconds"`
}

type ikatDialStatusError struct{ status int }

func (e ikatDialStatusError) Error() string {
	return fmt.Sprintf("Ikat WebSocket returned HTTP %d", e.status)
}

// Run maintains the authenticated Ikat bot session that owns Nebartva's
// approval components. REST publication alone is insufficient: Ikat delivers
// button presses only to a live session for the component-owning bot.
func (i *Ikat) Run(ctx context.Context, handler InteractionHandler) error {
	if handler == nil {
		return errors.New("Ikat interaction handler is required")
	}
	backoff := 250 * time.Millisecond
	for {
		err := i.runSession(ctx, handler)
		if ctx.Err() != nil {
			return nil
		}
		var status ikatDialStatusError
		if errors.As(err, &status) && (status.status == http.StatusUnauthorized || status.status == http.StatusForbidden) {
			return ErrDelivery
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (i *Ikat) runSession(ctx context.Context, handler InteractionHandler) error {
	endpoint := *i.baseURL
	endpoint.Scheme = map[string]string{"https": "wss", "http": "ws"}[strings.ToLower(endpoint.Scheme)]
	if endpoint.Scheme == "" {
		return ErrDelivery
	}
	endpoint.Path = strings.TrimRight(i.baseURL.Path, "/") + "/api/v1/plugins/ws"
	endpoint.RawQuery = ""
	endpoint.Fragment = ""
	header := make(http.Header)
	header.Set("Authorization", "Token "+i.token)
	httpClient := &http.Client{Transport: i.http.Transport, CheckRedirect: i.http.CheckRedirect}
	connection, response, err := websocket.Dial(ctx, endpoint.String(), &websocket.DialOptions{HTTPClient: httpClient, HTTPHeader: header})
	if err != nil {
		if response != nil {
			return ikatDialStatusError{status: response.StatusCode}
		}
		return err
	}
	defer connection.CloseNow()
	connection.SetReadLimit(ikatMaximumFrameBytes)

	handshakeContext, cancelHandshake := context.WithTimeout(ctx, ikatHandshakeTimeout)
	if err := i.writeEnvelope(handshakeContext, connection, "plugin.session.hello", map[string]any{"capabilities": []string{}}); err != nil {
		cancelHandshake()
		return err
	}
	messageType, payload, err := connection.Read(handshakeContext)
	cancelHandshake()
	if err != nil || messageType != websocket.MessageText {
		return ErrDelivery
	}
	envelope, err := parseIkatEnvelope(payload)
	if err != nil || envelope.Type != "ikat.session.accepted" || envelope.BotID != i.botUserID {
		return ErrDelivery
	}
	var accepted ikatAccepted
	if err := json.Unmarshal(envelope.Payload, &accepted); err != nil || accepted.SessionID == "" || accepted.BotID != i.botUserID {
		return ErrDelivery
	}
	heartbeatEvery := 30 * time.Second
	if accepted.HeartbeatIntervalSeconds >= 5 && accepted.HeartbeatIntervalSeconds <= 300 {
		heartbeatEvery = time.Duration(accepted.HeartbeatIntervalSeconds) * time.Second
	}

	sessionContext, cancelSession := context.WithCancel(ctx)
	defer cancelSession()
	heartbeatErrors := make(chan error, 1)
	go func() {
		ticker := time.NewTicker(heartbeatEvery)
		defer ticker.Stop()
		for {
			select {
			case <-sessionContext.Done():
				return
			case <-ticker.C:
				writeContext, cancel := context.WithTimeout(sessionContext, 5*time.Second)
				err := i.writeEnvelope(writeContext, connection, "plugin.session.heartbeat", map[string]any{"status": "online"})
				cancel()
				if err != nil {
					select {
					case heartbeatErrors <- err:
					default:
					}
					_ = connection.Close(websocket.StatusInternalError, "heartbeat failed")
					return
				}
			}
		}
	}()

	for {
		messageType, payload, err = connection.Read(sessionContext)
		if err != nil {
			select {
			case heartbeatErr := <-heartbeatErrors:
				return heartbeatErr
			default:
				return err
			}
		}
		if messageType != websocket.MessageText {
			return ErrDelivery
		}
		envelope, err = parseIkatEnvelope(payload)
		if err != nil || envelope.BotID != i.botUserID {
			return ErrDelivery
		}
		if envelope.Type != "ikat.component.invoked" {
			continue
		}
		var reference struct {
			InteractionID string `json:"interaction_id"`
			ChannelID     string `json:"channel_id"`
			MessageID     string `json:"message_id"`
		}
		if err := json.Unmarshal(envelope.Payload, &reference); err != nil || reference.InteractionID == "" {
			continue
		}
		handleContext, cancel := context.WithTimeout(sessionContext, ikatCallbackTimeout)
		handleErr := handler(handleContext, append([]byte(nil), envelope.Payload...))
		callbackErr := i.respondInteraction(handleContext, reference.InteractionID, reference.ChannelID, reference.MessageID, handleErr)
		cancel()
		if callbackErr != nil {
			return callbackErr
		}
	}
}

func (i *Ikat) respondInteraction(ctx context.Context, interactionID, channelID, messageID string, handleErr error) error {
	// Successful settlement already posted a normal result. Acknowledge
	// the component without emitting a second result or a human-only system notice.
	payload := map[string]any{"type": "update_message", "data": map[string]any{"component_state": map[string]any{"nebartva": "resolved"}}}
	if handleErr != nil {
		content := "The decision could not be applied. Check the request status before retrying."
		var delivery SettlementDeliveryError
		if errors.As(handleErr, &delivery) {
			content = "The request is " + delivery.State + "; updating its approval notification failed."
		} else if errors.Is(handleErr, ErrActor) {
			content = "This user is not authorized to decide the request."
		}
		if err := i.publishInteractionNotice(ctx, interactionID, channelID, messageID, content); err != nil {
			return err
		}
		payload = map[string]any{"type": "deferred_message", "data": map[string]any{}}
	}
	path := "/api/v1/interactions/" + url.PathEscape(interactionID) + "/callback"
	if err := i.doJSON(ctx, http.MethodPost, path, payload, nil); err != nil {
		return ErrDelivery
	}
	return nil
}

func (i *Ikat) publishInteractionNotice(ctx context.Context, interactionID, channelID, messageID, content string) error {
	// Verify ownership against the authority's stored card before posting a notice.
	var message struct {
		Author struct {
			ID string `json:"id"`
		} `json:"author"`
	}
	path := "/api/v1/channels/" + url.PathEscape(channelID) + "/messages/" + url.PathEscape(messageID)
	if err := i.doJSON(ctx, http.MethodGet, path, nil, &message); err != nil || message.Author.ID != i.botUserID {
		return ErrDelivery
	}
	return i.doJSON(ctx, http.MethodPost, "/api/v1/messages", map[string]any{
		"channel_id": channelID, "content": content,
		"client_send_id": "nebartva:interaction:" + interactionID,
	}, nil)
}

func (i *Ikat) writeEnvelope(ctx context.Context, connection *websocket.Conn, eventType string, payload any) error {
	envelope := map[string]any{
		"type": eventType, "event_id": ikatID(), "trace_id": ikatID(),
		"sent_at": time.Now().UTC().Format(time.RFC3339Nano), "bot_id": i.botUserID, "payload": payload,
	}
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return err
	}
	return connection.Write(ctx, websocket.MessageText, encoded)
}

func parseIkatEnvelope(payload []byte) (ikatEnvelope, error) {
	if len(payload) == 0 || len(payload) > ikatMaximumFrameBytes {
		return ikatEnvelope{}, ErrInteraction
	}
	var envelope ikatEnvelope
	if err := json.Unmarshal(payload, &envelope); err != nil || envelope.Type == "" || envelope.EventID == "" || envelope.TraceID == "" || envelope.SentAt == "" || envelope.BotID == "" || len(envelope.Payload) == 0 {
		return ikatEnvelope{}, ErrInteraction
	}
	return envelope, nil
}

func ikatID() string {
	value := make([]byte, 18)
	if _, err := rand.Read(value); err != nil {
		return fmt.Sprintf("fallback-%d", time.Now().UnixNano())
	}
	return base64.RawURLEncoding.EncodeToString(value)
}
