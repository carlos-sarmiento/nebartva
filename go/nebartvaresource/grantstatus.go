package nebartvaresource

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"
)

func grantNotFound() error {
	return newError(http.StatusNotFound, CategoryGrantNotFound, "the authority knows no such grant for this service")
}

// GrantStatus is the owning service's view of one grant.
type GrantStatus struct {
	GrantID   string
	Active    bool
	ExpiresAt *time.Time
	RevokedAt *time.Time
}

// GrantStatus reads GET /v1/grants/{grant_id} with the service token. It
// returns a grant_not_found [*Error] (matching [ErrGrantNotFound]) when the authority reports no such grant for this
// service, and authority_unavailable for every other failure. Use it to
// re-check a grant the service keeps enforcing; it never replaces the
// per-request online decision.
func (a *Authorizer) GrantStatus(ctx context.Context, grantID string) (*GrantStatus, error) {
	if grantID == "" || len(grantID) > 128 {
		return nil, grantNotFound()
	}
	data, err := a.call(ctx, http.MethodGet, "/v1/grants/"+url.PathEscape(grantID), nil, false)
	if errors.Is(err, errNotFound) {
		return nil, grantNotFound()
	}
	if err != nil {
		return nil, err
	}
	answer, err := decodeAnswer(data)
	if err != nil {
		return nil, err
	}
	if answer["grant_id"] != grantID {
		return nil, unavailable("grant status names another grant")
	}
	active, ok := answer["active"].(bool)
	if !ok {
		return nil, unavailable("grant status active is not a boolean")
	}
	status := &GrantStatus{GrantID: grantID, Active: active}
	for key, target := range map[string]**time.Time{"expires_at": &status.ExpiresAt, "revoked_at": &status.RevokedAt} {
		raw, present := answer[key]
		if !present {
			return nil, unavailable("grant status is missing " + key)
		}
		if raw == nil {
			continue
		}
		value, ok := jsonInteger(raw)
		if !ok {
			return nil, unavailable("grant status " + key + " is not an integer")
		}
		stamp := time.Unix(value, 0).UTC()
		*target = &stamp
	}
	return status, nil
}
