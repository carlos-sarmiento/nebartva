// Package duration parses configuration durations.
//
// A duration is a YAML string holding exactly one non-negative integer and
// one unit: ms, s, m, h, or d, where d is exactly 24 hours. Examples: 500ms,
// 30s, 5m, 48h, 14d. Bare numbers, fractions, signs, compound values such as
// 1h30m, whitespace, and uppercase units are rejected, and so is a value that
// does not fit a time.Duration. Each configuration key narrows the accepted
// range or granularity in its own validation.
package duration

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"time"

	"gopkg.in/yaml.v3"
)

// Day is exactly 24 hours; a configuration day is not a calendar day.
const Day = 24 * time.Hour

var pattern = regexp.MustCompile(`^(0|[1-9][0-9]*)(ms|s|m|h|d)$`)

var units = map[string]time.Duration{
	"ms": time.Millisecond,
	"s":  time.Second,
	"m":  time.Minute,
	"h":  time.Hour,
	"d":  Day,
}

// Duration is a configuration duration. Its zero value is 0s.
type Duration time.Duration

// Parse accepts exactly the duration grammar.
func Parse(value string) (Duration, error) {
	match := pattern.FindStringSubmatch(value)
	if match == nil {
		return 0, fmt.Errorf("duration %q must be one non-negative integer and one unit (ms, s, m, h, or d), for example 30s", value)
	}
	count, err := strconv.ParseInt(match[1], 10, 64)
	unit := units[match[2]]
	if err != nil || count > math.MaxInt64/int64(unit) {
		return 0, fmt.Errorf("duration %q is too large", value)
	}
	return Duration(time.Duration(count) * unit), nil
}

// UnmarshalYAML accepts only a plain or quoted string scalar in the duration
// grammar. A bare integer such as 30 is rejected even though it would be a
// valid count, because it carries no unit.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		return fmt.Errorf("line %d: a duration must be a string with a unit, for example 30s", node.Line)
	}
	parsed, err := Parse(node.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", node.Line, err)
	}
	*d = parsed
	return nil
}

// MarshalYAML writes the canonical string form.
func (d Duration) MarshalYAML() (any, error) {
	if d < 0 {
		return nil, errors.New("negative durations cannot be written")
	}
	return d.String(), nil
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// WholeSeconds reports the value in seconds and whether it is a whole number
// of seconds.
func (d Duration) WholeSeconds() (int64, bool) {
	value := time.Duration(d)
	return int64(value / time.Second), value%time.Second == 0
}

// String formats the value in the largest unit that represents it exactly,
// so it parses back to the same value. Negative values never come from
// Parse; they format as Go's time.Duration does.
func (d Duration) String() string {
	value := time.Duration(d)
	if value < 0 {
		return value.String()
	}
	if value == 0 {
		return "0s"
	}
	for _, unit := range []struct {
		name string
		size time.Duration
	}{{"d", Day}, {"h", time.Hour}, {"m", time.Minute}, {"s", time.Second}} {
		if value%unit.size == 0 {
			return strconv.FormatInt(int64(value/unit.size), 10) + unit.name
		}
	}
	if value%time.Millisecond == 0 {
		return strconv.FormatInt(int64(value/time.Millisecond), 10) + "ms"
	}
	return value.String()
}
