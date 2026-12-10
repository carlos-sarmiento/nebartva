package canonicaljson

import (
	"errors"
	"testing"
)

func TestCanonicalize(t *testing.T) {
	got, err := Canonicalize([]byte(`{"z":1.00,"a":[true,{"n":1e2}]}`), 1024, 8)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"a":[true,{"n":100}],"z":1}` {
		t.Fatalf("got %s", got)
	}
}

func TestCanonicalizeRejectsDuplicateAndDeepKeys(t *testing.T) {
	for _, input := range []string{`{"a":1,"a":2}`, `[[[[]]]]`} {
		_, err := Canonicalize([]byte(input), 1024, 2)
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: error = %v", input, err)
		}
	}
}

func FuzzCanonicalizeNeverPanics(f *testing.F) {
	f.Add([]byte(`{"resource":"status"}`))
	f.Fuzz(func(t *testing.T, input []byte) {
		_, _ = Canonicalize(input, 4096, 16)
	})
}
