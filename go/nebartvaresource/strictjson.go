package nebartvaresource

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

const maximumJSONDepth = 256

var errStrictJSON = errors.New("invalid JSON")

// decodeStrict decodes exactly one JSON value. It rejects invalid UTF-8
// (encoding/json would silently replace it), duplicate object member names at
// any depth, trailing data, and nesting deeper than 256. Numbers are kept as
// json.Number so integers and fractions stay distinguishable.
func decodeStrict(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, errStrictJSON
	}
	scan := json.NewDecoder(bytes.NewReader(data))
	scan.UseNumber()
	if err := walkUnique(scan, 0); err != nil {
		return nil, errStrictJSON
	}
	if _, err := scan.Token(); err != io.EOF {
		return nil, errStrictJSON
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, errStrictJSON
	}
	return value, nil
}

func walkUnique(decoder *json.Decoder, depth int) error {
	if depth > maximumJSONDepth {
		return errStrictJSON
	}
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			nameToken, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := nameToken.(string)
			if !ok {
				return errStrictJSON
			}
			if _, duplicate := seen[name]; duplicate {
				return errStrictJSON
			}
			seen[name] = struct{}{}
			if err := walkUnique(decoder, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := walkUnique(decoder, depth+1); err != nil {
				return err
			}
		}
	default:
		return errStrictJSON
	}
	_, err = decoder.Token()
	return err
}

// strictValid reports whether data is one strict JSON value.
func strictValid(data []byte) bool {
	_, err := decodeStrict(data)
	return err == nil
}

var integerPattern = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)

// jsonInteger returns value as an int64 when it is a JSON integer literal
// (no fraction or exponent) that fits.
func jsonInteger(value any) (int64, bool) {
	number, ok := value.(json.Number)
	if !ok || !integerPattern.MatchString(string(number)) {
		return 0, false
	}
	parsed, err := strconv.ParseInt(string(number), 10, 64)
	return parsed, err == nil
}

// marshalJSON encodes without HTML escaping and without a trailing newline.
func marshalJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}
