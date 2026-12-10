package nebartvaresource

import (
	"context"
	"net/http"
	"time"
)

const maximumRevocationBody = 16 * 1024

// RevocationNotice is one grant revocation pushed by the authority.
type RevocationNotice struct {
	GrantID string
	// RevokedAt is nil when the notice carries no time.
	RevokedAt *time.Time
	// Reason is nil when absent or null.
	Reason *string
}

// RevocationHook receives a notice. Returning an error answers 503 so the
// authority retries the push.
type RevocationHook func(ctx context.Context, notice RevocationNotice) error

// RevocationHandler serves POST /.well-known/nebartva/revocations. Order:
// method POST (else 405), callback credential (401, before the body is read),
// body at most 16 KiB (413 revocation_too_large), then lenient parsing: a
// JSON object with a non-empty string grant_id; revoked_at absent, null, an
// integer, or an RFC 3339 string; reason absent, null, or a string; unknown
// members ignored. Anything else is 400 revocation_invalid. The hook runs,
// then 204. A nil hook acknowledges without grant state.
func RevocationHandler(config *Config, hook RevocationHook) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeCategory(w, http.StatusMethodNotAllowed, CategoryMethodNotAllowed)
			return
		}
		if err := CheckCallback(config, r.Header); err != nil {
			writeCategory(w, http.StatusUnauthorized, CategoryCallbackUnauthorized)
			return
		}
		body, tooLarge, err := readLimited(r, maximumRevocationBody)
		if tooLarge {
			writeCategory(w, http.StatusRequestEntityTooLarge, CategoryRevocationTooLarge)
			return
		}
		if err != nil {
			writeCategory(w, http.StatusBadRequest, CategoryRequestIncomplete)
			return
		}
		notice, ok := ParseRevocation(body)
		if !ok {
			writeCategory(w, http.StatusBadRequest, CategoryRevocationInvalid)
			return
		}
		if hook != nil {
			if err := hook(r.Context(), notice); err != nil {
				writeCategory(w, http.StatusServiceUnavailable, CategoryRevocationUnavailable)
				return
			}
		}
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNoContent)
	})
}

// ParseRevocation parses a revocation body leniently (see
// [RevocationHandler]). Duplicate members are refused as ambiguous.
func ParseRevocation(body []byte) (RevocationNotice, bool) {
	value, err := decodeStrict(body)
	if err != nil {
		return RevocationNotice{}, false
	}
	object, ok := value.(map[string]any)
	if !ok {
		return RevocationNotice{}, false
	}
	grantID, ok := object["grant_id"].(string)
	if !ok || grantID == "" {
		return RevocationNotice{}, false
	}
	notice := RevocationNotice{GrantID: grantID}
	switch revoked := object["revoked_at"].(type) {
	case nil:
	case string:
		stamp, err := time.Parse(time.RFC3339, revoked)
		if err != nil {
			return RevocationNotice{}, false
		}
		stamp = stamp.UTC()
		notice.RevokedAt = &stamp
	default:
		seconds, ok := jsonInteger(revoked)
		if !ok {
			return RevocationNotice{}, false
		}
		stamp := time.Unix(seconds, 0).UTC()
		notice.RevokedAt = &stamp
	}
	switch reason := object["reason"].(type) {
	case nil:
	case string:
		notice.Reason = &reason
	default:
		return RevocationNotice{}, false
	}
	return notice, true
}
