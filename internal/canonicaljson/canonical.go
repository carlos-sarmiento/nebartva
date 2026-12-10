package canonicaljson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strconv"
	"strings"
)

var ErrInvalid = errors.New("payload_invalid")

func Canonicalize(data []byte, maxBytes, maxDepth int) ([]byte, error) {
	if len(data) == 0 || len(data) > maxBytes {
		return nil, ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	value, err := parseValue(decoder, 0, maxDepth)
	if err != nil {
		return nil, ErrInvalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	var output bytes.Buffer
	if err := writeCanonical(&output, value); err != nil {
		return nil, ErrInvalid
	}
	if output.Len() > maxBytes {
		return nil, ErrInvalid
	}
	return output.Bytes(), nil
}

func parseValue(decoder *json.Decoder, depth, maxDepth int) (any, error) {
	if depth > maxDepth {
		return nil, ErrInvalid
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			object := map[string]any{}
			for decoder.More() {
				nameToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				name, ok := nameToken.(string)
				if !ok {
					return nil, ErrInvalid
				}
				if _, duplicate := object[name]; duplicate {
					return nil, ErrInvalid
				}
				child, err := parseValue(decoder, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				object[name] = child
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
				return nil, ErrInvalid
			}
			return object, nil
		case '[':
			array := []any{}
			for decoder.More() {
				child, err := parseValue(decoder, depth+1, maxDepth)
				if err != nil {
					return nil, err
				}
				array = append(array, child)
			}
			if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
				return nil, ErrInvalid
			}
			return array, nil
		default:
			return nil, ErrInvalid
		}
	case string, bool, nil, json.Number:
		return value, nil
	default:
		return nil, ErrInvalid
	}
}

func writeCanonical(output *bytes.Buffer, value any) error {
	switch value := value.(type) {
	case nil:
		output.WriteString("null")
	case bool:
		output.WriteString(strconv.FormatBool(value))
	case string:
		encoded, _ := json.Marshal(value)
		output.Write(encoded)
	case json.Number:
		normalized, err := normalizeNumber(value.String())
		if err != nil {
			return err
		}
		output.WriteString(normalized)
	case []any:
		output.WriteByte('[')
		for index, item := range value {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeCanonical(output, item); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		output.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				output.WriteByte(',')
			}
			encoded, _ := json.Marshal(key)
			output.Write(encoded)
			output.WriteByte(':')
			if err := writeCanonical(output, value[key]); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", value)
	}
	return nil
}

func normalizeNumber(input string) (string, error) {
	if strings.ContainsAny(input, ".eE") {
		rational := new(big.Rat)
		if _, ok := rational.SetString(input); !ok {
			return "", ErrInvalid
		}
		if rational.IsInt() {
			return rational.Num().String(), nil
		}
		// JSON decimal exponents always have denominators composed of 2s and 5s.
		denominator := new(big.Int).Set(rational.Denom())
		twos, fives := 0, 0
		for new(big.Int).Mod(denominator, big.NewInt(2)).Sign() == 0 {
			denominator.Div(denominator, big.NewInt(2))
			twos++
		}
		for new(big.Int).Mod(denominator, big.NewInt(5)).Sign() == 0 {
			denominator.Div(denominator, big.NewInt(5))
			fives++
		}
		if denominator.Cmp(big.NewInt(1)) != 0 {
			return "", ErrInvalid
		}
		digits := max(twos, fives)
		return strings.TrimRight(strings.TrimRight(rational.FloatString(digits), "0"), "."), nil
	}
	integer := new(big.Int)
	if _, ok := integer.SetString(input, 10); !ok {
		return "", ErrInvalid
	}
	return integer.String(), nil
}
