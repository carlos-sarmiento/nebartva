package nebartvaresource

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
)

// AttestationHeader carries the request attestation, passed to the authority
// byte for byte and never decoded for identity.
const AttestationHeader = "Nebartva-Request"

// RequestFacts is the framework-neutral view of one received request.
type RequestFacts struct {
	// Method is the request method as received.
	Method string
	// Target is the request target exactly as received: the raw path, then
	// "?" and the raw query. It is never the decoded path.
	Target string
	// Path is the decoded path, including the mount prefix when there is one.
	// MCP-ness and discovery classify on [RequestFacts.RoutingPath] instead.
	Path string
	// MountPrefix is the prefix the application is mounted under, as its own
	// router sees it (the ASGI root_path, an axum nest, a Hono sub-app). It is
	// deployment configuration and is never read from a client header such as
	// X-Forwarded-Prefix. Empty means mounted at the root.
	MountPrefix string
	// Header holds every received header; values for a repeated name are
	// kept in order.
	Header http.Header
	// Body is the exact body bytes. Leave it nil and set BodySHA256 for a
	// streamed body.
	Body []byte
	// BodySHA256 is a precomputed unpadded base64url SHA-256 of the body
	// that the service already trusts (never one read from the attestation).
	// When set, the caller must hash the bytes it actually consumes with
	// [NewDigestReader] and abort before any effect on a mismatch.
	BodySHA256 string
}

// FactsFromRequest builds the facts of r with the already-read body. The
// target is r.RequestURI when it is in origin form, otherwise the escaped
// path and raw query of r.URL.
func FactsFromRequest(r *http.Request, body []byte) RequestFacts {
	target := r.RequestURI
	if !strings.HasPrefix(target, "/") {
		target = r.URL.EscapedPath()
		if r.URL.RawQuery != "" {
			target += "?" + r.URL.RawQuery
		}
	}
	return RequestFacts{Method: r.Method, Target: target, Path: r.URL.Path, Header: r.Header, Body: body}
}

// RoutingPath returns [RequestFacts.Path] with [RequestFacts.MountPrefix]
// removed, as the application's own router sees it.
func (f RequestFacts) RoutingPath() string { return RoutingPath(f.Path, f.MountPrefix) }

// RoutingPath returns path with the mount prefix the application is mounted
// under removed. The rule is the same in every package: an empty or "/" prefix
// names no mount and leaves path alone; otherwise the prefix is reduced to one
// leading "/" with no trailing "/" - path equal to it routes to "/", a "/"
// after it strips the prefix, and anything else is a wiring mismatch that
// leaves path unchanged rather than a client error, so /opsmcp under prefix
// /ops routes as /opsmcp. The prefix is deployment configuration: never pass
// one read from a client header.
func RoutingPath(path, mountPrefix string) string {
	if mountPrefix == "" || mountPrefix == "/" {
		return path
	}
	prefix := "/" + strings.Trim(mountPrefix, "/")
	if path == prefix {
		return "/"
	}
	if strings.HasPrefix(path, prefix) && len(path) > len(prefix) && path[len(prefix)] == '/' {
		return path[len(prefix):]
	}
	return path
}

// ObservedRequest is the binding the authority compares with the signed
// request.
type ObservedRequest struct {
	Method         string            `json:"method"`
	PathQuery      string            `json:"path_query"`
	Headers        map[string]string `json:"headers"`
	BodySHA256     string            `json:"body_sha256"`
	IdempotencyKey string            `json:"idempotency_key,omitempty"`
}

// BodyDigest returns the unpadded base64url SHA-256 of body.
func BodyDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Local binding limits, matching what the authority accepts.
const (
	// MaximumAttestationBytes is the largest accepted Nebartva-Request value.
	MaximumAttestationBytes = 64 * 1024
	maximumPathQueryBytes   = 4096
	maximumHeaderValueBytes = 512
	maximumIdempotencyBytes = 256
)

var (
	methodPattern    = regexp.MustCompile(`^[A-Z]{1,16}$`)
	badPercentEscape = regexp.MustCompile(`%([^0-9A-Fa-f]|.[^0-9A-Fa-f]|.?$)`)
)

// validBinding refuses, before calling the authority, a binding it would
// refuse: the method, the target (origin form, visible ASCII, no fragment,
// valid percent escapes, at most 4096 bytes), selected header lengths and
// line breaks, and the digest.
func validBinding(method, pathQuery string, selected map[string]string, digest string) bool {
	if !methodPattern.MatchString(method) || len(pathQuery) == 0 || len(pathQuery) > maximumPathQueryBytes || pathQuery[0] != '/' || strings.Contains(pathQuery, "#") || badPercentEscape.MatchString(pathQuery) {
		return false
	}
	for i := 0; i < len(pathQuery); i++ {
		if pathQuery[i] < 0x21 || pathQuery[i] > 0x7e {
			return false
		}
	}
	for _, value := range selected {
		if len(value) > maximumHeaderValueBytes || strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	return len(selected["idempotency-key"]) <= maximumIdempotencyBytes && validDigest(digest)
}

func validDigest(digest string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(digest)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == digest
}

// singleHeader returns the one value of name. A repeated, empty, or padded
// value is headers_invalid; an absent one returns ok false.
func singleHeader(header http.Header, name string) (string, bool, error) {
	values := header.Values(name)
	if len(values) == 0 {
		return "", false, nil
	}
	if len(values) > 1 || values[0] == "" || strings.Trim(values[0], " \t") != values[0] {
		return "", false, headersInvalid(strings.ToLower(name) + " must appear once, not empty or padded")
	}
	return values[0], true, nil
}

// OtherCredentials are the headers [WithRejectOtherCredentials] refuses
// alongside an attestation.
var OtherCredentials = []string{"Authorization", "Cookie", "Agent-Session"}

// Observe extracts the attestation and builds the observed request. It is
// pure. Of the options, [WithAttestation] (which replaces the header) and
// [WithRejectOtherCredentials] apply. A missing or empty attestation is
// attestation_required (401); then refused other credentials, a repeated,
// padded, comma-joined, or over-64-KiB attestation, or an empty, repeated, or
// padded Content-Type or Idempotency-Key are headers_invalid (401); a binding
// the authority would refuse is request_invalid (400).
func Observe(facts RequestFacts, options ...Option) (string, ObservedRequest, error) {
	settings := collect(options)
	var attestation string
	if settings.attestation != nil {
		attestation = *settings.attestation
		if attestation == "" {
			return "", ObservedRequest{}, newError(http.StatusUnauthorized, CategoryAttestationRequired, "Nebartva request attestation required")
		}
	} else {
		value, present, err := singleHeader(facts.Header, AttestationHeader)
		if err != nil {
			return "", ObservedRequest{}, err
		}
		if !present {
			return "", ObservedRequest{}, newError(http.StatusUnauthorized, CategoryAttestationRequired, "Nebartva request attestation required")
		}
		attestation = value
	}
	if settings.rejectOtherCredentials {
		for _, name := range OtherCredentials {
			if len(facts.Header.Values(name)) > 0 {
				return "", ObservedRequest{}, headersInvalid("other credentials are not accepted alongside the attestation")
			}
		}
	}
	if len(attestation) > MaximumAttestationBytes || strings.Contains(attestation, ",") || strings.Trim(attestation, " \t") != attestation {
		return "", ObservedRequest{}, headersInvalid("the attestation is padded, comma-joined, or over 64 KiB")
	}
	observed, err := observe(facts)
	return attestation, observed, err
}

func observe(facts RequestFacts) (ObservedRequest, error) {
	selected := map[string]string{}
	for _, name := range []string{"Content-Type", "Idempotency-Key"} {
		value, present, err := singleHeader(facts.Header, name)
		if err != nil {
			return ObservedRequest{}, err
		}
		if present {
			selected[strings.ToLower(name)] = value
		}
	}
	digest := facts.BodySHA256
	if digest == "" {
		digest = BodyDigest(facts.Body)
	} else if facts.Body != nil {
		return ObservedRequest{}, errors.New("nebartva: a precomputed body digest replaces the body; set only one")
	}
	pathQuery, query, _ := strings.Cut(facts.Target, "?")
	if query != "" {
		pathQuery += "?" + query
	}
	if !validBinding(facts.Method, pathQuery, selected, digest) {
		return ObservedRequest{}, newError(http.StatusBadRequest, CategoryRequestInvalid, "the request binding fails local validation")
	}
	return ObservedRequest{
		Method:         facts.Method,
		PathQuery:      pathQuery,
		Headers:        selected,
		BodySHA256:     digest,
		IdempotencyKey: selected["idempotency-key"],
	}, nil
}
