package nebartvaresource

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"hash"
	"io"
	"net/http"
)

// ErrDigestMismatch matches (with errors.Is) the body_digest_mismatch (400)
// error a [DigestReader] returns when its bytes do not match the digest the
// request was authorized with.
var ErrDigestMismatch error = &Error{Status: http.StatusBadRequest, Category: CategoryBodyDigestMismatch}

const digestChunkBytes = 32 * 1024

// DigestReader checks a streamed body against the precomputed digest the
// request was authorized with ([RequestFacts].BodySHA256), which the service
// must already trust; the package never reads a digest out of the
// attestation.
//
// It withholds the most recent chunk it read until the next one arrives, so
// the consumer never sees the final bytes of a body that does not match: at
// end of input it releases them and returns io.EOF only when the whole body
// matched, and otherwise returns a body_digest_mismatch [*Error] (matching
// [ErrDigestMismatch]) without them. A consumer that treats any error as
// failure therefore aborts before completing an effect.
type DigestReader struct {
	reader    io.Reader
	expected  string
	hash      hash.Hash
	buffer    []byte
	held      []byte
	ready     []byte
	err       error
	confirmed bool
}

// NewDigestReader wraps r; expected is the unpadded base64url SHA-256 the
// request was authorized with.
func NewDigestReader(r io.Reader, expected string) *DigestReader {
	return &DigestReader{reader: r, expected: expected, hash: sha256.New()}
}

func (d *DigestReader) Read(p []byte) (int, error) {
	for empty := 0; ; empty++ {
		if len(d.ready) > 0 {
			n := copy(p, d.ready)
			d.ready = d.ready[n:]
			return n, nil
		}
		if d.err != nil {
			return 0, d.err
		}
		if empty >= 100 {
			return 0, io.ErrNoProgress
		}
		if d.buffer == nil {
			d.buffer = make([]byte, digestChunkBytes)
		}
		n, err := d.reader.Read(d.buffer)
		if n > 0 {
			d.hash.Write(d.buffer[:n])
			d.ready = d.held
			d.held = append([]byte(nil), d.buffer[:n]...)
			empty = -1
		}
		switch {
		case err == io.EOF:
			actual := base64.RawURLEncoding.EncodeToString(d.hash.Sum(nil))
			if subtle.ConstantTimeCompare([]byte(actual), []byte(d.expected)) == 1 {
				d.ready = append(d.ready, d.held...)
				d.err, d.confirmed = io.EOF, true
			} else {
				d.ready = nil
				d.err = newError(http.StatusBadRequest, CategoryBodyDigestMismatch, "request body does not match the authorized digest")
			}
			d.held = nil
		case err != nil:
			d.ready, d.held, d.err = nil, nil, err
		}
	}
}

// Verified reports whether the whole body was read and matched.
func (d *DigestReader) Verified() bool { return d.confirmed }
