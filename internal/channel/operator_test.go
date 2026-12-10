package channel

import (
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestOperatorAdapterDeliversOnlyToTheUI(t *testing.T) {
	adapter := NewOperator()
	reference, err := adapter.Publish(t.Context(), domain.Request{Channel: domain.Channel{Adapter: "operator", Target: "ui"}}, "nonce")
	if err != nil || reference != "" {
		t.Fatalf("reference=%q err=%v", reference, err)
	}
	for _, target := range []domain.Channel{{Adapter: "operator", Target: "chat"}, {Adapter: "ikat", Target: "ui"}} {
		if _, err := adapter.Publish(t.Context(), domain.Request{Channel: target}, "nonce"); err == nil {
			t.Fatalf("published to %#v", target)
		}
	}
	if err := adapter.Settle(t.Context(), domain.Request{}, "approved", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.ParseInteraction([]byte(`{}`)); err == nil {
		t.Fatal("operator adapter accepted a channel interaction")
	}
}
