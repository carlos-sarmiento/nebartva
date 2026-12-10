package requestattestation

import (
	"encoding/json"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
)

func TestValidateCapabilityScopeIsOptional(t *testing.T) {
	payload := json.RawMessage(`{"resource":"status"}`)
	for name, test := range map[string]struct {
		capability Capability
		valid      bool
		effective  domain.Scope
	}{
		"omitted scope":             {Capability{Type: "canary.read", Payload: payload}, true, domain.ScopeSession},
		"session scope":             {Capability{Type: "canary.read", Payload: payload, Scope: domain.ScopeSession}, true, domain.ScopeSession},
		"deprecated agent scope":    {Capability{Type: "canary.read", Payload: payload, Scope: domain.ScopeAgent}, true, domain.ScopeAgent},
		"unknown scope":             {Capability{Type: "canary.read", Payload: payload, Scope: "global"}, false, "global"},
		"fallback on omitted scope": {Capability{Type: "canary.read", Payload: payload, AllowAgentFallback: true}, true, domain.ScopeSession},
		"fallback on agent scope":   {Capability{Type: "canary.read", Payload: payload, Scope: domain.ScopeAgent, AllowAgentFallback: true}, false, domain.ScopeAgent},
		"subset on omitted scope":   {Capability{Type: "password.read", Payload: payload, AllowFieldSubset: true}, true, domain.ScopeSession},
		"subset on agent scope":     {Capability{Type: "password.read", Payload: payload, Scope: domain.ScopeAgent, AllowFieldSubset: true}, false, domain.ScopeAgent},
		"subset on other type":      {Capability{Type: "canary.read", Payload: payload, AllowFieldSubset: true}, false, domain.ScopeSession},
		"targets on omitted scope":  {Capability{Type: "ilekun.server.manage", Payload: payload, AllowTargetSubset: true}, true, domain.ScopeSession},
		"targets on agent scope":    {Capability{Type: "ilekun.server.manage", Payload: payload, Scope: domain.ScopeAgent, AllowTargetSubset: true}, true, domain.ScopeAgent},
		"targets padded object":     {Capability{Type: "ilekun.server.manage", Payload: json.RawMessage(" \n{\"servers\":[\"a\"]}"), AllowTargetSubset: true}, true, domain.ScopeSession},
		"targets on array payload":  {Capability{Type: "ilekun.server.manage", Payload: json.RawMessage(`["a"]`), AllowTargetSubset: true}, false, domain.ScopeSession},
		"targets on string payload": {Capability{Type: "ilekun.server.manage", Payload: json.RawMessage(`"a"`), AllowTargetSubset: true}, false, domain.ScopeSession},
		"targets with field subset": {Capability{Type: "password.read", Payload: payload, AllowFieldSubset: true, AllowTargetSubset: true}, false, domain.ScopeSession},
	} {
		t.Run(name, func(t *testing.T) {
			if err := ValidateCapability(test.capability); (err == nil) != test.valid {
				t.Fatalf("valid=%v want=%v err=%v", err == nil, test.valid, err)
			}
			if got := test.capability.EffectiveScope(); got != test.effective {
				t.Fatalf("effective scope=%q want=%q", got, test.effective)
			}
		})
	}
	encoded, err := json.Marshal(Capability{Type: "canary.read", Payload: payload})
	if err != nil || string(encoded) != `{"type":"canary.read","payload":{"resource":"status"}}` {
		t.Fatalf("omitted scope encoding=%s err=%v", encoded, err)
	}
}
