package nebartvaresource

import (
	"crypto/sha256"
	"crypto/subtle"
	"io"
	"net/http"
)

// Callback paths.
const (
	ValidationPath = "/.well-known/nebartva/validate"
	RevocationPath = "/.well-known/nebartva/revocations"
)

// CheckCallback authenticates a grant callback: the Authorization header must
// appear once and equal "Bearer <validation_token>", compared in constant
// time over SHA-256 digests of both values. Anything else, including the
// service token, is callback_unauthorized (401).
func CheckCallback(config *Config, header http.Header) error {
	unauthorized := newError(http.StatusUnauthorized, CategoryCallbackUnauthorized, "invalid callback credential")
	values := header.Values("Authorization")
	if len(values) != 1 || values[0] == "" {
		return unauthorized
	}
	supplied := sha256.Sum256([]byte(values[0]))
	expected := sha256.Sum256([]byte("Bearer " + config.ValidationToken.Value()))
	if subtle.ConstantTimeCompare(supplied[:], expected[:]) != 1 || config.ValidationToken.IsZero() {
		return unauthorized
	}
	return nil
}

// RegisterCallbacks mounts the validation and revocation handlers on mux at
// their standard paths. A nil onRevocation acknowledges revocations without
// grant state.
func RegisterCallbacks(mux *http.ServeMux, config *Config, policy ValidationPolicy, onRevocation RevocationHook) {
	mux.Handle(ValidationPath, ValidationHandler(config, policy))
	mux.Handle(RevocationPath, RevocationHandler(config, onRevocation))
}

// readLimited reads at most limit bytes; tooLarge reports a longer body.
func readLimited(r *http.Request, limit int64) (data []byte, tooLarge bool, err error) {
	if r.ContentLength > limit {
		return nil, true, nil
	}
	data, err = io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > limit {
		return nil, true, nil
	}
	return data, false, nil
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func writeCategory(w http.ResponseWriter, status int, category string) {
	body, _ := marshalJSON(map[string]string{"error": category})
	writeJSON(w, status, body)
}
