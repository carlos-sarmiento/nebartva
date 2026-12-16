package channel

import (
	"context"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

type Interaction struct {
	InteractionID    string
	RequestID        string
	Nonce            string
	Approve          bool
	OptionIndex      int
	ActorID          string
	ChannelTarget    string
	MessageReference string
}

type InteractionHandler func(context.Context, []byte) error

type Adapter interface {
	Name() string
	Publish(context.Context, domain.Request, string) (string, error)
	Settle(context.Context, domain.Request, string, string) error
	PublishRelease(context.Context, domain.GrantReleaseRequest, string) (string, error)
	SettleRelease(context.Context, domain.GrantReleaseRequest, string, string) error
	ParseInteraction([]byte) (Interaction, error)
}

// TargetChecker is implemented by adapters whose targets are fixed by
// configuration. The authority refuses a grant request naming any other
// target rather than storing a request that can never be delivered.
type TargetChecker interface {
	HasTarget(string) bool
}

// LiveAdapter owns an authenticated channel session and delivers interactions
// directly to the authority. The network session is channel infrastructure;
// request and grant semantics remain in the authority core.
type LiveAdapter interface {
	Adapter
	Run(context.Context, InteractionHandler) error
}
