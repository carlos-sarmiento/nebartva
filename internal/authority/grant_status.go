package authority

import (
	"context"
	"errors"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

// ServiceGrantStatus lets a resource service check whether a grant it owns is
// still active, without an agent session. Grants of other services, unknown
// IDs, and out-of-bounds IDs are all reported as not found.
func (a *Authority) ServiceGrantStatus(ctx context.Context, service domain.Service, grantID string) (domain.GrantStatus, error) {
	if grantID == "" || len(grantID) > 128 {
		return domain.GrantStatus{}, ErrGrantNotFound
	}
	status, err := a.store.ServiceGrantStatus(ctx, grantID, service.ID, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return domain.GrantStatus{}, ErrGrantNotFound
	}
	return status, err
}
