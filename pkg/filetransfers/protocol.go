// Package filetransfers implements the pw.oripoto/file-transfers
// contract. Authentication and domain authorization remain service hooks.
package filetransfers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	ExtensionID               = "pw.oripoto/file-transfers"
	ChunkSize           int64 = 8 * 1024 * 1024
	DefaultMaxFileBytes int64 = 2 * 1024 * 1024 * 1024
	TransferTTLSeconds  int64 = 1800
	MaxSafeInteger      int64 = 1<<53 - 1
	ContentType               = "application/octet-stream"
)

var ErrInvalid = errors.New("invalid file-transfer metadata")
var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var mimePattern = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+.^_`|~-]+/[A-Za-z0-9!#$%&'*+.^_`|~-]+$")
var originPattern = regexp.MustCompile(`^https://(?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)(?::[1-9][0-9]{0,4})?$`)

// A comma is excluded: frameworks join repeated headers with one.
var idempotencyPattern = regexp.MustCompile(`^[!-+\--~](?:[ -+\--~]{0,254}[!-+\--~])?$`)
var decimalPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// ValidateDigest checks the raw 32-byte SHA-256 hash's one canonical encoding.
func ValidateDigest(value string) error {
	if len(value) != 43 {
		return ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || len(decoded) != sha256.Size || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return ErrInvalid
	}
	return nil
}

func Digest(body []byte) string {
	sum := sha256.Sum256(body)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// DecodeStrict rejects unknown fields, duplicate object keys, and trailing JSON.
// Required-field and null checks belong to the wire validators below.
func DecodeStrict(data []byte, out any) error {
	if len(data) > 1024*1024 || !utf8.Valid(data) {
		return ErrInvalid
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := uniqueJSON(dec); err != nil {
		return ErrInvalid
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrInvalid
	}
	if err := exactFields(data, reflect.TypeOf(out)); err != nil {
		return ErrInvalid
	}
	dec = json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return ErrInvalid
	}
	return nil
}

// encoding/json accepts case-insensitive field names and null scalar values.
// The wire contract accepts neither; inspect the raw object before decoding.
func exactFields(data []byte, typ reflect.Type) error {
	if typ == nil {
		return ErrInvalid
	}
	if typ == reflect.TypeOf(json.RawMessage{}) {
		return nil
	}
	if typ.Kind() == reflect.Pointer {
		if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
			return nil
		}
		return exactFields(data, typ.Elem())
	}
	if typ.Kind() == reflect.Interface {
		return nil
	}
	if typ.Kind() == reflect.Struct {
		var object map[string]json.RawMessage
		if json.Unmarshal(data, &object) != nil || object == nil {
			return ErrInvalid
		}
		fields := map[string]reflect.Type{}
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if name == "" {
				name = field.Name
			}
			if name != "-" && field.IsExported() {
				fields[name] = field.Type
			}
		}
		for name, raw := range object {
			field, ok := fields[name]
			if !ok || exactFields(raw, field) != nil {
				return ErrInvalid
			}
		}
		return nil
	}
	if typ.Kind() == reflect.Slice || typ.Kind() == reflect.Array {
		var items []json.RawMessage
		if json.Unmarshal(data, &items) != nil {
			return ErrInvalid
		}
		for _, raw := range items {
			if exactFields(raw, typ.Elem()) != nil {
				return ErrInvalid
			}
		}
		return nil
	}
	if typ.Kind() == reflect.Map {
		return nil
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return ErrInvalid
	}
	return nil
}

func uniqueJSON(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			key, err := dec.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return ErrInvalid
			}
			seen[name] = true
			if err := uniqueJSON(dec); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := uniqueJSON(dec); err != nil {
				return err
			}
		}
	default:
		return ErrInvalid
	}
	_, err = dec.Token()
	return err
}

func required(data []byte, names ...string) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil || fields == nil {
		return ErrInvalid
	}
	for _, name := range names {
		if _, ok := fields[name]; !ok {
			return ErrInvalid
		}
	}
	return nil
}

func validString(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validFilename(s string) bool {
	return validString(s) && utf8.RuneCountInString(s) <= 255 && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}
func validMime(s string) bool {
	kind, params, err := mime.ParseMediaType(s)
	return mimePattern.MatchString(s) && err == nil && kind != "" && strings.Contains(kind, "/") && len(params) == 0 && !strings.Contains(s, ";") && strings.TrimSpace(s) == s
}

// ValidateOrigin requires an exact HTTPS origin, never a URL chosen by metadata.
func ValidateOrigin(origin string) error {
	u, err := url.Parse(origin)
	if !originPattern.MatchString(origin) || err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.ContainsAny(origin, "\\\r\n\t") {
		return ErrInvalid
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port > 65535 {
			return ErrInvalid
		}
	}
	if u.String() != origin {
		return ErrInvalid
	}
	return nil
}

type TransferError struct {
	Code      string `json:"code"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

var errorStatus = map[string]int{
	"invalid_argument": 400, "unauthenticated": 401, "permission_denied": 403,
	"not_found": 404, "transfer_not_ready": 409, "transfer_in_use": 409,
	"conflict": 409, "transfer_expired": 410, "too_large": 413,
	"quota_exceeded": 429, "unavailable": 503,
}

func (e TransferError) Validate() error {
	status, ok := errorStatus[e.Code]
	if !ok || !validString(e.Message) || e.Retryable != (status == 429 || status == 503) {
		return ErrInvalid
	}
	return nil
}
func (e TransferError) HTTPStatus() int { return errorStatus[e.Code] }

// errorMessages are the only messages the library sends: one fixed,
// non-disclosing sentence per code, identical in every language.
var errorMessages = map[string]string{
	"invalid_argument": "Invalid argument", "unauthenticated": "Unauthenticated",
	"permission_denied": "Permission denied", "not_found": "Not found",
	"transfer_not_ready": "Transfer not ready", "transfer_in_use": "Transfer in use",
	"conflict": "Conflict", "transfer_expired": "Transfer expired", "too_large": "Too large",
	"quota_exceeded": "Quota exceeded", "unavailable": "Unavailable",
}

func ptrError(e TransferError) *TransferError { return &e }

// canonicalError is the sanitized error for code; an unknown code is
// unavailable.
func canonicalError(code string) TransferError {
	if _, ok := errorStatus[code]; !ok {
		code = "unavailable"
	}
	return TransferError{Code: code, Message: errorMessages[code], Retryable: code == "quota_exceeded" || code == "unavailable"}
}

type Descriptor struct {
	TransferID     string         `json:"transfer_id"`
	ServiceID      string         `json:"service_id"`
	Direction      string         `json:"direction"`
	Status         string         `json:"status"`
	Filename       string         `json:"filename"`
	MIMEType       string         `json:"mime_type"`
	SizeBytes      *int64         `json:"size_bytes"`
	SHA256         *string        `json:"sha256"`
	ExpiresAt      int64          `json:"expires_at"`
	URL            string         `json:"url"`
	ChunkSizeBytes int64          `json:"chunk_size_bytes"`
	Error          *TransferError `json:"error,omitempty"`
}

func ParseDescriptor(data []byte, origin string) (Descriptor, error) {
	var d Descriptor
	if DecodeStrict(data, &d) != nil || required(data, "transfer_id", "service_id", "direction", "status", "filename", "mime_type", "size_bytes", "sha256", "expires_at", "url", "chunk_size_bytes") != nil {
		return d, ErrInvalid
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	if raw, ok := fields["error"]; ok && bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return d, ErrInvalid
	}
	return d, d.Validate(origin)
}
func (d Descriptor) Validate(origin string) error {
	if !uuidPattern.MatchString(d.TransferID) || !validString(d.ServiceID) || !validFilename(d.Filename) || !validMime(d.MIMEType) || d.ExpiresAt <= 0 || d.ExpiresAt > MaxSafeInteger || d.ChunkSizeBytes != ChunkSize {
		return ErrInvalid
	}
	if d.Direction != "upload" && d.Direction != "download" {
		return ErrInvalid
	}
	switch d.Status {
	case "reserved", "receiving", "preparing", "ready", "claimed", "consumed", "released", "expired", "failed":
	default:
		return ErrInvalid
	}
	if d.Status == "preparing" && d.Direction != "download" {
		return ErrInvalid
	}
	if d.Direction == "download" {
		switch d.Status {
		case "reserved", "receiving", "claimed", "consumed":
			return ErrInvalid
		}
	}
	if (d.SizeBytes == nil || d.SHA256 == nil) && (d.Direction != "download" || (d.Status != "preparing" && d.Status != "failed" && d.Status != "released" && d.Status != "expired")) {
		return ErrInvalid
	}
	if d.SizeBytes != nil && (*d.SizeBytes < 0 || *d.SizeBytes > MaxSafeInteger) {
		return ErrInvalid
	}
	if d.SHA256 != nil && ValidateDigest(*d.SHA256) != nil {
		return ErrInvalid
	}
	if (d.Status == "failed") != (d.Error != nil) {
		return ErrInvalid
	}
	if d.Error != nil && d.Error.Validate() != nil {
		return ErrInvalid
	}
	if ValidateOrigin(origin) != nil || d.URL != origin+"/mcp/transfers/"+d.TransferID+"/content" {
		return ErrInvalid
	}
	return nil
}

// Route is a canonical transfer request, without domain or credential data.
type Route struct {
	TransferID string
	Kind       string
	ChunkIndex int64
	Offset     int64
	Length     int64
	Interval   bool
}

func decimal(s string) (int64, error) {
	if !decimalPattern.MatchString(s) {
		return 0, ErrInvalid
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n > MaxSafeInteger {
		return 0, ErrInvalid
	}
	return n, nil
}

// ParseRoute rejects escaping, ambiguous queries and every nontransfer route.
func ParseRoute(method, pathQuery string) (Route, error) {
	r := Route{}
	if strings.ContainsAny(pathQuery, "%#\\\r\n\t ") {
		return r, ErrInvalid
	}
	path, query, hasQuery := strings.Cut(pathQuery, "?")
	parts := strings.Split(path, "/")
	if len(parts) < 5 || parts[0] != "" || parts[1] != "mcp" || parts[2] != "transfers" || !uuidPattern.MatchString(parts[3]) {
		return r, ErrInvalid
	}
	r.TransferID = parts[3]
	switch {
	case len(parts) == 5 && parts[4] == "content" && (method == "GET" || method == "PUT"):
		r.Kind = "content"
		if hasQuery {
			if method != "GET" {
				return r, ErrInvalid
			}
			params := strings.Split(query, "&")
			if len(params) != 2 || !strings.HasPrefix(params[0], "offset=") || !strings.HasPrefix(params[1], "length=") {
				return r, ErrInvalid
			}
			var err error
			r.Offset, err = decimal(strings.TrimPrefix(params[0], "offset="))
			if err != nil {
				return r, err
			}
			r.Length, err = decimal(strings.TrimPrefix(params[1], "length="))
			if err != nil || r.Length == 0 {
				return r, ErrInvalid
			}
			r.Interval = true
		}
	case len(parts) == 5 && parts[4] == "complete" && method == "POST" && !hasQuery:
		r.Kind = "complete"
	case len(parts) == 6 && parts[4] == "chunks" && method == "PUT" && !hasQuery:
		r.Kind = "chunk"
		var err error
		r.ChunkIndex, err = decimal(parts[5])
		if err != nil {
			return r, err
		}
	default:
		return r, ErrInvalid
	}
	return r, nil
}

func (r Route) ValidateInterval(size int64) error {
	if size < 0 || (r.Interval && (r.Offset >= size || r.Length > size-r.Offset)) {
		return ErrInvalid
	}
	return nil
}

type SignRequest struct {
	Server         string `json:"server"`
	Method         string `json:"method"`
	PathQuery      string `json:"path_query"`
	ContentType    string `json:"content_type"`
	BodySHA256     string `json:"body_sha256"`
	IdempotencyKey string `json:"idempotency_key,omitempty"`
}

func (s SignRequest) Validate(access string) error {
	if !validString(s.Server) || ValidateDigest(s.BodySHA256) != nil {
		return ErrInvalid
	}
	if access != "read" && access != "read_write" {
		return ErrInvalid
	}
	if _, err := ParseRoute(s.Method, s.PathQuery); err != nil {
		return err
	}
	if access == "read" && s.Method != "GET" {
		return ErrInvalid
	}
	if (s.Method == "GET" || s.Method == "POST") && s.BodySHA256 != Digest(nil) {
		return ErrInvalid
	}
	if s.IdempotencyKey != "" && !idempotencyPattern.MatchString(s.IdempotencyKey) {
		return ErrInvalid
	}
	return nil
}
