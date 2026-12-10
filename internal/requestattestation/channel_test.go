package requestattestation

import (
	"strings"
	"testing"
)

func TestSessionChannel(t *testing.T) {
	const channel = "00000000-0000-7000-8000-0000000000a1"
	const sub = "aaaaaaaa-bbbb-cccc-dddd-eeee00000001"
	for session, want := range map[string]string{
		"ikat-" + channel:                                  "ikat:" + channel,
		"ikat-" + channel + "-" + sub:                      "ikat:" + channel,
		"ikat-" + channel + "-subagent-" + sub:             "ikat-subagent:" + channel,
		"ikat-" + channel + "-" + sub + "-subagent-" + sub: "ikat-subagent:" + channel,
		"binder-" + channel:                                "binder:" + channel,
		"binder-" + channel + "-subagent-" + sub:           "binder-subagent:" + channel,
		"binder-Run.1_2":                                   "binder:Run.1_2",
		"":                                                 "", channel: "", "binder": "", "binder-": "", "-binder": "",
		"IKAT-abc": "", "ikat-" + strings.ToUpper(channel): "",
		"webhook-session-abc123": "", "subagent-abc123": "", "memory-abc123": "", "lossless-abc123": "",
		"webhook-h" + strings.Repeat("0", 32):                       "",
		"binder-h" + strings.Repeat("0", 32):                        "",
		"binder-h" + strings.Repeat("0", 32) + "-subagent-" + sub:   "",
		"ikat-" + channel + "-memory-flush-" + sub:                  "",
		"binder-" + channel + "-lossless-recall-" + sub:             "",
		"ikat-" + channel + "-subagent-" + sub + "-subagent-" + sub: "",
		"binder-" + channel + " ":                                   "", "binder-" + strings.Repeat("k", 129): "",
		strings.Repeat("k", 33) + "-key": "",
	} {
		t.Run(session, func(t *testing.T) {
			if got := SessionChannel(session); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
