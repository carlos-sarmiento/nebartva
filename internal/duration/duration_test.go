package duration

import (
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestParseAcceptsTheGrammar(t *testing.T) {
	for value, want := range map[string]time.Duration{
		"0s":    0,
		"0ms":   0,
		"500ms": 500 * time.Millisecond,
		"30s":   30 * time.Second,
		"5m":    5 * time.Minute,
		"48h":   48 * time.Hour,
		"14d":   14 * 24 * time.Hour,
		"90d":   2160 * time.Hour,
		"1d":    24 * time.Hour,
	} {
		got, err := Parse(value)
		if err != nil || got.Std() != want {
			t.Errorf("Parse(%q) = %v, %v; want %v", value, got.Std(), err, want)
		}
	}
}

func TestParseRejectsEverythingElse(t *testing.T) {
	for _, value := range []string{
		"", "30", "s", "-1s", "+1s", "1.5s", ".5s", "1h30m", " 30s", "30s ", "30 s",
		"30S", "1H", "1D", "01s", "00s", "1us", "1µs", "1ns", "1w", "1y", "1sec", "1e3s",
		"0x10s", "1_000s", "30s\n", "106752d", "9223372036854775808ms", "99999999999999999999s",
	} {
		if got, err := Parse(value); err == nil {
			t.Errorf("Parse(%q) = %v; want an error", value, got.Std())
		}
	}
}

func TestParseRejectsOverflowAtTheBoundary(t *testing.T) {
	maxDays := int64(1<<63-1) / int64(Day)
	if _, err := Parse(itoa(maxDays) + "d"); err != nil {
		t.Fatalf("largest whole-day value rejected: %v", err)
	}
	if _, err := Parse(itoa(maxDays+1) + "d"); err == nil {
		t.Fatal("overflowing day value accepted")
	}
}

func itoa(value int64) string {
	var digits []byte
	for value > 0 {
		digits = append([]byte{byte('0' + value%10)}, digits...)
		value /= 10
	}
	return string(digits)
}

func TestUnmarshalYAMLRequiresAStringWithAUnit(t *testing.T) {
	var accepted struct {
		Plain  Duration `yaml:"plain"`
		Quoted Duration `yaml:"quoted"`
	}
	if err := yaml.Unmarshal([]byte("plain: 30s\nquoted: '5m'\n"), &accepted); err != nil {
		t.Fatal(err)
	}
	if accepted.Plain.Std() != 30*time.Second || accepted.Quoted.Std() != 5*time.Minute {
		t.Fatalf("decoded %v and %v", accepted.Plain.Std(), accepted.Quoted.Std())
	}
	for _, document := range []string{
		"value: 30\n", "value: '30'\n", "value: 1.5\n", "value: 1h30m\n", "value: [30s]\n",
		"value: {s: 30}\n", "value: !!int 30\n", "value: true\n", "value: 30S\n",
	} {
		var target struct {
			Value Duration `yaml:"value"`
		}
		if err := yaml.Unmarshal([]byte(document), &target); err == nil {
			t.Errorf("decoded %q as %v; want an error", strings.TrimSpace(document), target.Value.Std())
		}
	}
	// YAML null never reaches the unmarshaler: it decodes like an omitted
	// key, and each key's validation decides what omission means.
	var omitted struct {
		Value Duration `yaml:"value"`
	}
	if err := yaml.Unmarshal([]byte("value: null\n"), &omitted); err != nil || omitted.Value != 0 {
		t.Fatalf("null = %v, %v", omitted.Value.Std(), err)
	}
}

func TestStringRoundTrips(t *testing.T) {
	for value, want := range map[time.Duration]string{
		0:                       "0s",
		500 * time.Millisecond:  "500ms",
		1500 * time.Millisecond: "1500ms",
		30 * time.Second:        "30s",
		90 * time.Second:        "90s",
		5 * time.Minute:         "5m",
		time.Hour:               "1h",
		36 * time.Hour:          "36h",
		7 * Day:                 "7d",
	} {
		if got := Duration(value).String(); got != want {
			t.Errorf("String(%v) = %q; want %q", value, got, want)
		}
		parsed, err := Parse(Duration(value).String())
		if err != nil || parsed.Std() != value {
			t.Errorf("round trip of %v = %v, %v", value, parsed.Std(), err)
		}
	}
	out, err := yaml.Marshal(struct {
		Value Duration `yaml:"value"`
	}{Duration(3 * time.Hour)})
	if err != nil || string(out) != "value: 3h\n" {
		t.Fatalf("marshal = %q, %v", out, err)
	}
}

func TestWholeSeconds(t *testing.T) {
	if seconds, whole := Duration(90 * time.Second).WholeSeconds(); seconds != 90 || !whole {
		t.Fatalf("90s = %d, %v", seconds, whole)
	}
	if _, whole := Duration(1500 * time.Millisecond).WholeSeconds(); whole {
		t.Fatal("1500ms reported as whole seconds")
	}
}
