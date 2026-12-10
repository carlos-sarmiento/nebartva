package filetransfers

import "errors"

// ErrorResponse maps shared failures into the same sanitized envelope for HTTP
// and SDK tool adapters. Only the code survives: the message is the fixed
// message for that code, and unknown service errors become unavailable.
func ErrorResponse(err error) map[string]TransferError {
	return map[string]TransferError{"error": errorDetail(err)}
}

func errorDetail(err error) TransferError {
	var known *StoreError
	switch {
	case errors.As(err, &known):
		return canonicalError(known.Code)
	case errors.Is(err, ErrInvalid):
		return canonicalError("invalid_argument")
	}
	return canonicalError("unavailable")
}
