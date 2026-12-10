package filetransfers

import (
	"encoding/json"
	"testing"
)

func TestContextSchemaMustBeSelfContained(t *testing.T) {
	for _, keyword := range referenceKeywords {
		raw := json.RawMessage(`{"type":"object","additionalProperties":false,"properties":{"value":{"` + keyword + `":"#/x"}}}`)
		if canonicalSchema(raw) == nil {
			t.Errorf("accepted %s", keyword)
		}
	}
	for _, raw := range []string{`{"type":"array","additionalProperties":false}`, `{"type":"object"}`, `{"type":"object","additionalProperties":false,"properties":{"a":{"type":"bogus"}}}`} {
		if canonicalSchema(json.RawMessage(raw)) == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	if canonicalSchema(json.RawMessage(`{"type":"object","properties":{"account":{"type":"string"}},"required":["account"],"additionalProperties":false}`)) != nil {
		t.Error("refused a strict self-contained schema")
	}
}

func TestContextValidatedAgainstSchema(t *testing.T) {
	schema := json.RawMessage(`{"type":"object","properties":{"account":{"type":"string"}},"required":["account"],"additionalProperties":false}`)
	if validateContext(schema, json.RawMessage(`{"account":"a"}`)) != nil {
		t.Error("refused a valid context")
	}
	for _, raw := range []string{`{}`, `{"account":5}`, `{"account":"a","x":1}`} {
		if validateContext(schema, json.RawMessage(raw)) == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
