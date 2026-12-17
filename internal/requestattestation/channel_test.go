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
		"notes-" + channel:                                 "notes:" + channel,
		"notes-" + channel + "-subagent-" + sub:            "notes-subagent:" + channel,
		"notes-Run.1_2":                                    "notes:Run.1_2",
		"":                                                 "", channel: "", "notes": "", "notes-": "", "-notes": "",
		"IKAT-abc": "", "ikat-" + strings.ToUpper(channel): "",
		"webhook-session-abc123": "", "subagent-abc123": "", "memory-abc123": "", "lossless-abc123": "",
		"webhook-h" + strings.Repeat("0", 32):                       "",
		"notes-h" + strings.Repeat("0", 32):                         "",
		"notes-h" + strings.Repeat("0", 32) + "-subagent-" + sub:    "",
		"ikat-" + channel + "-memory-flush-" + sub:                  "",
		"notes-" + channel + "-lossless-recall-" + sub:              "",
		"ikat-" + channel + "-subagent-" + sub + "-subagent-" + sub: "",
		"notes-" + channel + " ":                                    "", "notes-" + strings.Repeat("k", 129): "",
		strings.Repeat("k", 33) + "-key": "",
	} {
		t.Run(session, func(t *testing.T) {
			if got := SessionChannel(session); got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
}
