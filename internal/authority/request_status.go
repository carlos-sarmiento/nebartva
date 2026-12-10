package authority

import (
	"context"
	"errors"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// RequestStatus reports the approval decision, not current authorization.
// The original requesting session and resource service must both match.
type RequestStatus struct {
	RequestID        string     `json:"request_id"`
	State            string     `json:"state"`
	RequestExpiresAt *time.Time `json:"request_expires_at"`
}

func (a *Authority) ServiceRequestStatus(ctx context.Context, service domain.Service, principal identity.Principal, id string) (RequestStatus, error) {
	if id == "" || len(id) > 128 {
		return RequestStatus{}, ErrRequestNotFound
	}
	request, err := a.store.Request(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return RequestStatus{}, ErrRequestNotFound
	}
	if err != nil {
		return RequestStatus{}, err
	}
	if request.ServiceID != service.ID || request.AgentID != principal.AgentID || request.SessionFingerprint != principal.SessionFingerprint {
		return RequestStatus{}, ErrRequestNotFound
	}
	state := request.Status
	// Read-only expiry projection; the normal sweeper owns persistence and audit.
	if state == "pending" && request.ExpiresAt != nil && !a.now().Before(*request.ExpiresAt) {
		state = "expired"
	}
	return RequestStatus{RequestID: request.ID, State: state, RequestExpiresAt: request.ExpiresAt}, nil
}
