package filetransfers

import (
	"embed"
	"encoding/json"
	"strings"
)

// schemas are copies of contracts/file-transfers/{descriptor,common}.schema.json
// (this module cannot embed files outside its directory); a test keeps them
// identical.
//
//go:embed schemas/*.schema.json
var schemas embed.FS

// DescriptorSchema returns a fresh, fully inlined copy of the canonical wire
// descriptor schema. It has no identifiers or references, so domain output
// schemas can embed it at any depth without changing reference resolution.
// Runtime checks still enforce configured origin, owner and lifecycle binding.
func DescriptorSchema() (json.RawMessage, error) {
	raw, err := schemas.ReadFile("schemas/descriptor.schema.json")
	if err != nil {
		return nil, err
	}
	common, err := schemas.ReadFile("schemas/common.schema.json")
	if err != nil {
		return nil, err
	}
	var root map[string]any
	var definitions struct {
		Defs map[string]json.RawMessage `json:"$defs"`
	}
	if json.Unmarshal(raw, &root) != nil || json.Unmarshal(common, &definitions) != nil {
		return nil, ErrInvalid
	}
	delete(root, "$id")
	delete(root, "$schema")
	var inline func(any) error
	inline = func(node any) error {
		switch value := node.(type) {
		case map[string]any:
			if reference, exists := value["$ref"]; exists {
				ref, ok := reference.(string)
				name, local := strings.CutPrefix(ref, "common.schema.json#/$defs/")
				definition, found := definitions.Defs[name]
				if !ok || !local || !found {
					return ErrInvalid
				}
				var expanded map[string]any
				if json.Unmarshal(definition, &expanded) != nil {
					return ErrInvalid
				}
				delete(value, "$ref")
				// The canonical corpus uses references without siblings. Refuse a
				// future collision instead of silently changing schema semantics.
				for key, item := range expanded {
					if _, exists := value[key]; exists {
						return ErrInvalid
					}
					value[key] = item
				}
			}
			for _, child := range value {
				if err := inline(child); err != nil {
					return err
				}
			}
		case []any:
			for _, child := range value {
				if err := inline(child); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := inline(root); err != nil {
		return nil, err
	}
	return json.Marshal(root)
}
