package channel

import (
	"context"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

// Operator delivers approvals only to the Nebartva operator UI. Pending
// requests already appear there, so publishing succeeds at once and the
// request is never retried by maintenance. Decisions are made only through
// the operator API, so there are no channel interactions and nothing to
// settle afterwards.
type Operator struct{}

func NewOperator() *Operator { return &Operator{} }

func (*Operator) Name() string { return "operator" }

func (o *Operator) Publish(_ context.Context, request domain.Request, _ string) (string, error) {
	if request.Channel.Adapter != o.Name() || request.Channel.Target != "ui" {
		return "", ErrDelivery
	}
	return "", nil
}

func (*Operator) Settle(context.Context, domain.Request, string, string) error { return nil }

func (*Operator) PublishRelease(context.Context, domain.GrantReleaseRequest, string) (string, error) {
	return "", nil
}

func (*Operator) SettleRelease(context.Context, domain.GrantReleaseRequest, string, string) error {
	return nil
}

func (*Operator) ParseInteraction([]byte) (Interaction, error) { return Interaction{}, ErrInteraction }
