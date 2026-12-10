package requestattestation

import "regexp"

// SessionChannel derives originating-channel provenance from a verified agent
// session ID. It is not an approval destination and grants no authority.
// Unknown, internal-worker, and irreversible hashed session IDs have no channel.
func SessionChannel(sessionID string) string {
	if workerSession.MatchString(sessionID) {
		return ""
	}
	if match := ikatSession.FindStringSubmatch(sessionID); match != nil {
		return "ikat:" + match[1]
	}
	if match := ikatSubagentSession.FindStringSubmatch(sessionID); match != nil {
		return "ikat-subagent:" + match[1]
	}
	if match := subagentSession.FindStringSubmatch(sessionID); match != nil {
		if channelSource(match[1], match[2]) {
			return match[1] + "-subagent:" + match[2]
		}
		return ""
	}
	if match := ordinarySession.FindStringSubmatch(sessionID); match != nil && channelSource(match[1], match[2]) {
		return match[1] + ":" + match[2]
	}
	return ""
}

const sessionUUID = `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`
const sessionSource = `[a-z][a-z0-9]{0,31}`
const sessionKey = `[A-Za-z0-9][A-Za-z0-9._-]{0,127}`

var (
	workerSession       = regexp.MustCompile(`^.+-(memory-flush|lossless-recall)-` + sessionUUID + `$`)
	ikatSession         = regexp.MustCompile(`^ikat-(` + sessionUUID + `)(-` + sessionUUID + `)?$`)
	ikatSubagentSession = regexp.MustCompile(`^ikat-(` + sessionUUID + `)(-` + sessionUUID + `)?-subagent-` + sessionUUID + `$`)
	subagentSession     = regexp.MustCompile(`^(` + sessionSource + `)-(` + sessionKey + `)-subagent-` + sessionUUID + `$`)
	ordinarySession     = regexp.MustCompile(`^(` + sessionSource + `)-(` + sessionKey + `)$`)
	hashedSessionKey    = regexp.MustCompile(`^h[0-9a-f]{32}$`)
)

func channelSource(source, key string) bool {
	switch source {
	case "ikat", "subagent", "webhook", "memory", "lossless":
		return false
	}
	return !hashedSessionKey.MatchString(key)
}
