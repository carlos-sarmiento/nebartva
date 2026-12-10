package authority

import "errors"

var (
	ErrGrantNotFound          = errors.New("grant_not_found")
	ErrRequestNotFound        = errors.New("request_not_found")
	ErrRequestDeadlineInvalid = errors.New("request_deadline_invalid")
)

// RequestRefusal refuses a well-formed request that asks for something the
// calling service may not have. It is answered with HTTP 400 and Reason, and
// never after a replay claim, so the attestation is not consumed. Most are
// decided before verification; the service identity's refusal of
// include_session_id is decided after it, so only a verified service identity
// learns that it is one.
type RequestRefusal struct{ Reason string }

func (r *RequestRefusal) Error() string { return r.Reason }
