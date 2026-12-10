package filetransfers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RequestBinding is the observed request a transfer route submits to the
// authority: the same fields and JSON names as Nebartva's request binding
// (client.RequestBinding in the root module), so a service converts it with a
// plain type conversion. This module does not import the root module.
type RequestBinding struct {
	Method         string            `json:"method"`
	PathQuery      string            `json:"path_query"`
	Headers        map[string]string `json:"headers"`
	BodySHA256     string            `json:"body_sha256"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

// HTTPAuthorizer must call Nebartva once with include_principal and the exact
// observed binding, requiring a live allow for requirement. Content-Type policy
// belongs to the resource service, which can inspect binding.Headers or wrap
// this handler before accepting a request. A nil requirement
// means identity-only authentication for an unknown ID. It returns only the
// authority's verified identity/session and grant deadline; never trust token
// claims for identity. Neither the library nor this callback verifies keys.
type HTTPAuthorizer func(context.Context, string, RequestBinding, *OperationBinding) (Access, error)

type HTTPHandler struct {
	Store     *Store
	Authorize HTTPAuthorizer
	Access    string
}

// MaxBufferedUploads bounds request bodies a Store holds in memory while
// their observed digest is authorized. Each body is at most ChunkSize bytes.
const MaxBufferedUploads = 16

// UploadBufferWindow bounds how long an unauthorized body may take to arrive.
// A body that takes longer has outlived its 30-second attestation anyway.
const UploadBufferWindow = 30 * time.Second

// bufferBody reads one bounded upload body before authorization, so its
// observed digest can be submitted to Nebartva. Nothing about the transfer is
// consulted: the bound and the outcome are the same for every transfer ID.
func (s *Store) bufferBody(ctx context.Context, w http.ResponseWriter, r *http.Request) ([]byte, error) {
	if r.ContentLength > ChunkSize {
		return nil, failure("too_large")
	}
	select {
	case s.buffers <- struct{}{}:
	default:
		return nil, failure("unavailable")
	}
	defer func() { <-s.buffers }()
	deadline := time.Now().Add(UploadBufferWindow)
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = r.Body.Close() })
	defer stop()
	capacity := int64(512)
	if r.ContentLength > 0 {
		capacity = r.ContentLength
	}
	buffer := bytes.NewBuffer(make([]byte, 0, capacity))
	n, err := buffer.ReadFrom(io.LimitReader(&streamContextReader{ctx: ctx, reader: r.Body}, ChunkSize+1))
	if err == nil {
		err = ctx.Err()
	}
	if n > ChunkSize {
		return nil, failure("too_large")
	}
	if err != nil {
		return nil, ErrInvalid
	}
	return buffer.Bytes(), nil
}

func headerValues(headers http.Header, name string) []string {
	var values []string
	for key, v := range headers {
		if strings.EqualFold(key, name) {
			values = append(values, v...)
		}
	}
	return values
}
func presentHeader(headers http.Header, name string) bool {
	for key := range headers {
		if strings.EqualFold(key, name) {
			return true
		}
	}
	return false
}

// bindingForAuthorization returns the record's capability requirement and,
// for an upload, the SHA-256 the service reserved in files_prepare_upload. The
// reservation digest is service state, never a value read from a request.
func (s *Store) bindingForAuthorization(id string) (*OperationBinding, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, "", failure("unavailable")
	}
	r, err := s.load(id)
	if err != nil {
		var failure *StoreError
		if errors.As(err, &failure) && failure.Code == "not_found" {
			return nil, "", nil
		}
		return nil, "", err
	}
	copy := r.Binding
	copy.Context = append(json.RawMessage{}, copy.Context...)
	copy.Authorization = append(json.RawMessage{}, copy.Authorization...)
	reserved := ""
	if r.Descriptor.Direction == "upload" && r.Descriptor.SHA256 != nil {
		reserved = *r.Descriptor.SHA256
	}
	return &copy, reserved, nil
}
func writeTransferError(w http.ResponseWriter, err error) {
	detail := errorDetail(err)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if detail.Code == "transfer_not_ready" {
		w.Header().Set("Retry-After", "2")
	}
	w.WriteHeader(detail.HTTPStatus())
	_ = json.NewEncoder(w).Encode(struct {
		Error TransferError `json:"error"`
	}{detail})
}
func (h HTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.Store == nil || h.Authorize == nil || (h.Access != "read" && h.Access != "read_write") {
		writeTransferError(w, failure("unavailable"))
		return
	}
	// Order: credentials (401), Range (400), route (400), then the selected
	// headers (400). A comma means repeated values joined by a framework.
	attestations := headerValues(r.Header, "Nebartva-Request")
	if len(attestations) != 1 || strings.TrimSpace(attestations[0]) != attestations[0] || attestations[0] == "" || strings.Contains(attestations[0], ",") || presentHeader(r.Header, "Authorization") || presentHeader(r.Header, "Proxy-Authorization") || presentHeader(r.Header, "Cookie") || presentHeader(r.Header, "Agent-Session") {
		writeTransferError(w, failure("unauthenticated"))
		return
	}
	if presentHeader(r.Header, "Range") {
		writeTransferError(w, ErrInvalid)
		return
	}
	route, err := ParseRoute(r.Method, r.URL.RequestURI())
	if err != nil {
		writeTransferError(w, err)
		return
	}
	types := headerValues(r.Header, "Content-Type")
	keys := headerValues(r.Header, "Idempotency-Key")
	if len(types) > 1 || len(keys) > 1 || (len(types) == 1 && strings.Contains(types[0], ",")) {
		writeTransferError(w, ErrInvalid)
		return
	}
	binding := RequestBinding{Method: r.Method, PathQuery: r.URL.RequestURI(), Headers: map[string]string{}, BodySHA256: Digest(nil)}
	// Content-Type is service policy. Authenticate the observed header without
	// substituting a shared transport value or interpreting the media type.
	if len(types) == 1 {
		binding.Headers["content-type"] = types[0]
	}
	if len(keys) == 1 {
		binding.IdempotencyKey = keys[0]
		binding.Headers["idempotency-key"] = keys[0]
		if !idempotencyPattern.MatchString(keys[0]) {
			writeTransferError(w, ErrInvalid)
			return
		}
	}
	requirement, reserved, lookupError := h.Store.bindingForAuthorization(route.TransferID)
	// The authority compares the agent's signed body digest with the digest
	// observed here; nothing is read from the attestation. A whole-file PUT to
	// a known upload is bound to the reservation digest the agent also signed,
	// and its streamed bytes are verified before any effect. Other PUT bodies
	// (chunks, and PUTs to unknown or non-upload IDs) are at most one chunk, so
	// they are buffered and bound to the digest of the bytes actually received.
	var buffered []byte
	if r.Method == "PUT" {
		if route.Kind == "content" && reserved != "" {
			binding.BodySHA256 = reserved
		} else {
			if buffered, err = h.Store.bufferBody(r.Context(), w, r); err != nil {
				writeTransferError(w, err)
				return
			}
			binding.BodySHA256 = Digest(buffered)
		}
	}
	// A storage failure still cannot disclose record existence. Authenticate
	// without record detail, then return the unavailable result.
	access, err := h.Authorize(r.Context(), attestations[0], binding, requirement)
	if err != nil {
		writeTransferError(w, err)
		return
	}
	if err = h.Store.checkAuthorizedAccess(access); err != nil {
		writeTransferError(w, err)
		return
	}
	if h.Access == "read" && r.Method != "GET" {
		writeTransferError(w, failure("permission_denied"))
		return
	}
	if lookupError != nil {
		writeTransferError(w, lookupError)
		return
	}
	if requirement == nil {
		writeTransferError(w, failure("not_found"))
		return
	}
	descriptor, err := h.Store.Status(access, route.TransferID)
	if err != nil {
		writeTransferError(w, err)
		return
	}
	deadline := h.Store.now().Add(5 * time.Minute)
	if expiry := time.Unix(descriptor.ExpiresAt, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	if !access.GrantDeadline.IsZero() && access.GrantDeadline.Before(deadline) {
		deadline = access.GrantDeadline
	}
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	control := http.NewResponseController(w)
	_ = control.SetReadDeadline(deadline)
	_ = control.SetWriteDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = r.Body.Close() })
	defer stop()
	if r.Method != "PUT" {
		n, readErr := io.Copy(io.Discard, io.LimitReader(r.Body, 1))
		if readErr != nil || n != 0 {
			writeTransferError(w, ErrInvalid)
			return
		}
	}
	if r.Method == "GET" {
		download, err := h.Store.OpenDownload(access, route.TransferID)
		if err != nil {
			writeTransferError(w, err)
			return
		}
		defer download.Close()
		size := *download.Descriptor.SizeBytes
		offset := int64(0)
		length := size
		if route.Interval {
			if route.ValidateInterval(size) != nil {
				writeTransferError(w, ErrInvalid)
				return
			}
			offset = route.Offset
			length = route.Length
		}
		w.Header().Set("Content-Type", ContentType)
		w.Header().Set("Content-Length", strconv.FormatInt(length, 10))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = io.CopyN(w, &streamContextReader{ctx: ctx, reader: io.NewSectionReader(download.File, offset, length)}, length)
		return
	}
	var result Descriptor
	if route.Kind == "complete" {
		result, err = h.Store.Complete(ctx, access, route.TransferID)
	} else {
		var index *int64
		if route.Kind == "chunk" {
			index = &route.ChunkIndex
		}
		body := io.Reader(r.Body)
		if buffered != nil {
			body = bytes.NewReader(buffered)
		}
		result, err = h.Store.Receive(ctx, access, route.TransferID, index, binding.BodySHA256, body)
	}
	if err != nil {
		writeTransferError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}
func (s *Store) checkAuthorizedAccess(a Access) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.checkAccess(a)
}
