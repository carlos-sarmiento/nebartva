package filetransfers

import (
	"bytes"
	"encoding/json"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// compileContextSchema compiles an operation's context schema as JSON
// Schema Draft 2020-12, without network or file access.
func compileContextSchema(raw json.RawMessage) (*jsonschema.Schema, error) {
	document, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrInvalid
	}
	compiler := jsonschema.NewCompiler()
	compiler.DefaultDraft(jsonschema.Draft2020)
	if compiler.AddResource("urn:nebartva:context", document) != nil {
		return nil, ErrInvalid
	}
	schema, err := compiler.Compile("urn:nebartva:context")
	if err != nil {
		return nil, ErrInvalid
	}
	return schema, nil
}

// validateContext checks an instance against the operation's context schema
// before the service resolver sees it.
func validateContext(schema, instance json.RawMessage) error {
	compiled, err := compileContextSchema(schema)
	if err != nil {
		return err
	}
	value, err := jsonschema.UnmarshalJSON(bytes.NewReader(instance))
	if err != nil || compiled.Validate(value) != nil {
		return ErrInvalid
	}
	return nil
}
