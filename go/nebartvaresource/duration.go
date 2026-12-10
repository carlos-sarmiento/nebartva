package nebartvaresource

import (
	"math"
	"regexp"
	"strconv"
	"time"
)

var durationPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)(ms|s|m|h|d)$`)

var durationUnits = map[string]time.Duration{
	"ms": time.Millisecond,
	"s":  time.Second,
	"m":  time.Minute,
	"h":  time.Hour,
	"d":  24 * time.Hour,
}

// ParseDuration accepts exactly a duration string: one non-negative
// integer without a leading zero and one unit (ms, s, m, h, or d, where d is
// 24 hours). Bare numbers, fractions, signs, compound values such as 1h30m,
// whitespace, uppercase units, and values that overflow time.Duration are
// rejected with a duration_invalid [*Error].
func ParseDuration(text string) (time.Duration, error) {
	match := durationPattern.FindStringSubmatch(text)
	if match == nil {
		return 0, newError(0, CategoryDurationInvalid, "a duration is one non-negative integer and one unit (ms, s, m, h, d), for example 5s")
	}
	count, err := strconv.ParseInt(match[1], 10, 64)
	unit := durationUnits[match[2]]
	if err != nil || count > math.MaxInt64/int64(unit) {
		return 0, newError(0, CategoryDurationInvalid, "duration is too large")
	}
	return time.Duration(count) * unit, nil
}
