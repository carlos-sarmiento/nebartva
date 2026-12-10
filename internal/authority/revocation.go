package authority

import (
	"context"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

const (
	revocationRetryAfter  = 30 * time.Second
	revocationMaxAttempts = 10
	revocationBatchSize   = 50
	// Rows one service worker takes per pass; the rest follow when it finishes.
	revocationServiceBatch = 10
	revocationPushTimeout  = 10 * time.Second
)

// WaitRevocationNotifications blocks until every revocation delivery worker
// started so far has finished. Callers that need the database quiet after a
// revoking operation, such as tests, use it instead of sleeping.
func (a *Authority) WaitRevocationNotifications() {
	a.revocationWorkers.Wait()
}

// kickRevocationNotifications starts the background push of due revocation
// notifications without blocking the revoking caller. Calls that arrive while
// a push is running coalesce into one further pass, so a burst of revocations
// runs at most one push goroutine.
func (a *Authority) kickRevocationNotifications(ctx context.Context) {
	a.revocationMu.Lock()
	defer a.revocationMu.Unlock()
	if a.revocationRunning {
		a.revocationRerun = true
		return
	}
	a.revocationRunning = true
	a.revocationWorkers.Add(1)
	go func() {
		defer a.revocationWorkers.Done()
		// Detached from the revoking request, which ends before delivery does.
		background := context.WithoutCancel(ctx)
		for {
			a.deliverRevocationNotifications(background)
			a.revocationMu.Lock()
			if !a.revocationRerun {
				a.revocationRunning = false
				a.revocationMu.Unlock()
				return
			}
			a.revocationRerun = false
			a.revocationMu.Unlock()
		}
	}()
}

// deliverRevocationNotifications dispatches due notifications to one worker
// per service. Each service is delivered
// in order by at most one worker, and a worker stops at its service's first
// failed push, so a slow or unreachable callback only delays that service.
// Dispatch runs under revocationPassMu so a row is never pushed twice at once.
func (a *Authority) deliverRevocationNotifications(ctx context.Context) {
	a.revocationPassMu.Lock()
	defer a.revocationPassMu.Unlock()
	busy := make([]string, 0, len(a.revocationInFlight))
	for service := range a.revocationInFlight {
		busy = append(busy, service)
		// Its rows are picked up when that service's worker finishes.
		a.revocationDeferred[service] = true
	}
	due, err := a.store.DueRevocationNotifications(ctx, a.now(), revocationRetryAfter, revocationBatchSize, revocationServiceBatch, busy)
	if err != nil {
		return
	}
	byService := map[string][]store.RevocationNotification{}
	var order []string
	for _, notification := range due {
		service := notification.ServiceID
		if _, seen := byService[service]; !seen {
			order = append(order, service)
		}
		byService[service] = append(byService[service], notification)
	}
	for _, service := range order {
		notifications := byService[service]
		a.revocationInFlight[service] = true
		a.revocationWorkers.Add(1)
		go func() {
			defer a.revocationWorkers.Done()
			more := len(notifications) == revocationServiceBatch
			for _, notification := range notifications {
				if !a.pushRevocation(ctx, notification) {
					more = false // the rest wait for revocationRetryAfter
					break
				}
			}
			a.revocationPassMu.Lock()
			delete(a.revocationInFlight, service)
			deferred := a.revocationDeferred[service]
			delete(a.revocationDeferred, service)
			a.revocationPassMu.Unlock()
			if deferred || more {
				a.kickRevocationNotifications(ctx)
			}
		}()
	}
}

// pushRevocation delivers one notification and records the outcome. It
// reports false when the push failed.
func (a *Authority) pushRevocation(ctx context.Context, notification store.RevocationNotification) bool {
	pushContext, cancel := context.WithTimeout(ctx, revocationPushTimeout)
	err := a.validation.NotifyRevocation(pushContext, notification.ServiceID, domain.GrantRevocationNotification{
		GrantID: notification.GrantID, RevokedAt: notification.RevokedAt.Unix(), Reason: notification.Reason,
	})
	cancel()
	outcome, category := "delivered", ""
	if err != nil {
		outcome, category = "failed", err.Error()
	}
	_, _ = a.store.RecordRevocationDelivery(ctx, notification.ID, outcome, category, revocationMaxAttempts, a.now())
	return outcome != "failed"
}
