package filetransfers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestEmbeddedDescriptorSchemaMatchesCanonicalFixtures(t *testing.T) {
	raw, err := DescriptorSchema()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"$ref"`) || strings.Contains(string(raw), `"$id"`) {
		t.Fatal("descriptor schema is not safely embeddable")
	}
	var descriptor any
	if err := json.Unmarshal(raw, &descriptor); err != nil {
		t.Fatal(err)
	}
	outer := map[string]any{"type": "object", "properties": map[string]any{"result_transfer": descriptor}, "required": []any{"result_transfer"}, "additionalProperties": false}
	compiler := jsonschema.NewCompiler()
	if err := compiler.AddResource("https://fixture.test/result", outer); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile("https://fixture.test/result")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Cases []struct {
			Name, Schema string
			Valid        bool
			Value        any
		}
	}
	fixture(t, "schemas", &cases)
	for _, item := range cases.Cases {
		if item.Schema != "descriptor" {
			continue
		}
		t.Run(item.Name, func(t *testing.T) {
			got := schema.Validate(map[string]any{"result_transfer": item.Value}) == nil
			if got != item.Valid {
				t.Fatalf("schema valid=%v want=%v", got, item.Valid)
			}
		})
	}
	// Callers can modify their returned bytes without changing the next copy.
	raw[0] = '!'
	fresh, err := DescriptorSchema()
	if err != nil || !json.Valid(fresh) {
		t.Fatal("schema copy shared mutable storage")
	}
}
