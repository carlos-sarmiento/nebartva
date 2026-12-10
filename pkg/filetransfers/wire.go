package filetransfers

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

type Tools struct {
	PrepareUpload string `json:"prepareUpload,omitempty"`
	Status        string `json:"status"`
	Release       string `json:"release"`
}
type Capability struct {
	Role           string `json:"role"`
	Upload         bool   `json:"upload"`
	Download       bool   `json:"download"`
	Auth           string `json:"auth"`
	ChunkSizeBytes int64  `json:"chunkSizeBytes"`
	MaxFileBytes   int64  `json:"maxFileBytes"`
	Tools          Tools  `json:"tools"`
}

func (c Capability) Validate() error {
	if c.Role != "resource" || c.Auth != "nebartva-request" || c.ChunkSizeBytes != ChunkSize || c.MaxFileBytes < 0 || c.MaxFileBytes > MaxSafeInteger || !validString(c.Tools.Status) || !validString(c.Tools.Release) || c.Upload != (c.Tools.PrepareUpload != "") {
		return ErrInvalid
	}
	return nil
}
func ParseCapability(data []byte) (Capability, error) {
	var c Capability
	if DecodeStrict(data, &c) != nil || required(data, "role", "upload", "download", "auth", "chunkSizeBytes", "maxFileBytes", "tools") != nil {
		return c, ErrInvalid
	}
	var raw map[string]json.RawMessage
	_ = json.Unmarshal(data, &raw)
	if required(raw["tools"], "status", "release") != nil {
		return c, ErrInvalid
	}
	if !c.Upload {
		var tools map[string]json.RawMessage
		_ = json.Unmarshal(raw["tools"], &tools)
		if _, ok := tools["prepareUpload"]; ok {
			return c, ErrInvalid
		}
	}
	for _, key := range []string{"upload", "download"} {
		if bytes.Equal(raw[key], []byte("null")) {
			return c, ErrInvalid
		}
	}
	return c, c.Validate()
}

type PrepareUpload struct {
	Operation string                     `json:"operation"`
	Context   map[string]json.RawMessage `json:"context"`
	Filename  string                     `json:"filename"`
	MIMEType  string                     `json:"mime_type"`
	SizeBytes int64                      `json:"size_bytes"`
	SHA256    string                     `json:"sha256"`
}

func ParsePrepareUpload(data []byte) (PrepareUpload, error) {
	var p PrepareUpload
	if DecodeStrict(data, &p) != nil || required(data, "operation", "context", "filename", "mime_type", "size_bytes", "sha256") != nil || !validString(p.Operation) || p.Context == nil || !validFilename(p.Filename) || !validMime(p.MIMEType) || p.SizeBytes < 0 || p.SizeBytes > MaxSafeInteger || ValidateDigest(p.SHA256) != nil {
		return p, ErrInvalid
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(data, &fields)
	if bytes.Equal(fields["size_bytes"], []byte("null")) {
		return p, ErrInvalid
	}
	return p, nil
}

type SignResponse struct {
	URL         string `json:"url"`
	HeaderName  string `json:"header_name"`
	Attestation string `json:"attestation"`
	ExpiresAt   int64  `json:"expires_at"`
}

// Never include signing responses in log formatting.
func (SignResponse) String() string   { return "[REDACTED file-transfer signature]" }
func (SignResponse) GoString() string { return "[REDACTED file-transfer signature]" }

type FileService struct {
	Server       string     `json:"server"`
	ServiceID    string     `json:"service_id"`
	Origin       string     `json:"origin"`
	Access       string     `json:"access"`
	Capabilities Capability `json:"capabilities"`
}
type FileServices struct {
	Services    []FileService `json:"services"`
	Unavailable []string      `json:"unavailable"`
}

func ParseFileServices(data []byte) (FileServices, error) {
	var f FileServices
	if DecodeStrict(data, &f) != nil || required(data, "services", "unavailable") != nil || f.Services == nil || f.Unavailable == nil {
		return f, ErrInvalid
	}
	seen := map[string]bool{}
	previous := ""
	var raw struct {
		Services []json.RawMessage `json:"services"`
	}
	_ = json.Unmarshal(data, &raw)
	for i, s := range f.Services {
		if required(raw.Services[i], "server", "service_id", "origin", "access", "capabilities") != nil || !validString(s.Server) || !validString(s.ServiceID) || ValidateOrigin(s.Origin) != nil || (s.Access != "read" && s.Access != "read_write") || s.Capabilities.Validate() != nil || (s.Access == "read" && s.Capabilities.Upload) || seen[s.Server] || (i > 0 && s.Server <= previous) {
			return f, ErrInvalid
		}
		var r map[string]json.RawMessage
		_ = json.Unmarshal(raw.Services[i], &r)
		if _, err := ParseCapability(r["capabilities"]); err != nil {
			return f, err
		}
		seen[s.Server] = true
		previous = s.Server
	}
	if !sort.StringsAreSorted(f.Unavailable) {
		return f, ErrInvalid
	}
	for _, s := range f.Unavailable {
		if !validString(s) || seen[s] {
			return f, ErrInvalid
		}
		seen[s] = true
	}
	return f, nil
}

// ValidateWire dispatches shared conformance fixtures to native validators.
// Operation/context authorization and configured-origin checks are additional
// service boundary checks, not JSON shape validation.
func ValidateWire(schema string, data []byte) error {
	switch schema {
	case "descriptor":
		var d Descriptor
		if DecodeStrict(data, &d) != nil {
			return ErrInvalid
		}
		suffix := "/mcp/transfers/" + d.TransferID + "/content"
		if !strings.HasSuffix(d.URL, suffix) {
			return ErrInvalid
		}
		_, err := ParseDescriptor(data, strings.TrimSuffix(d.URL, suffix))
		return err
	case "capability":
		var head struct {
			Role string `json:"role"`
		}
		if json.Unmarshal(data, &head) != nil {
			return ErrInvalid
		}
		if head.Role == "gateway" {
			var g struct {
				Role          string `json:"role"`
				DiscoveryTool string `json:"discoveryTool"`
				SignerTool    string `json:"signerTool"`
			}
			if DecodeStrict(data, &g) != nil || g.DiscoveryTool != "ilekun__file_services" || g.SignerTool != "ilekun__sign_http_request" {
				return ErrInvalid
			}
			return nil
		}
		_, err := ParseCapability(data)
		return err
	case "prepare-upload":
		_, err := ParsePrepareUpload(data)
		return err
	case "lifecycle-input":
		var v struct {
			TransferID string `json:"transfer_id"`
		}
		if DecodeStrict(data, &v) != nil || !uuidPattern.MatchString(v.TransferID) {
			return ErrInvalid
		}
		return nil
	case "tool-metadata":
		var v struct {
			Kind json.RawMessage `json:"kind"`
		}
		if DecodeStrict(data, &v) != nil {
			return ErrInvalid
		}
		var s string
		if json.Unmarshal(v.Kind, &s) == nil {
			switch s {
			case "prepare-upload", "status", "release", "produces-download", "consumes-upload":
				return nil
			}
			return ErrInvalid
		}
		var values []string
		if json.Unmarshal(v.Kind, &values) != nil || len(values) != 2 || values[0] != "produces-download" || values[1] != "consumes-upload" {
			return ErrInvalid
		}
		return nil
	case "error":
		var v struct {
			Error TransferError `json:"error"`
		}
		if DecodeStrict(data, &v) != nil {
			return ErrInvalid
		}
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(data, &raw)
		if required(raw["error"], "code", "message", "retryable") != nil {
			return ErrInvalid
		}
		var fields map[string]json.RawMessage
		_ = json.Unmarshal(raw["error"], &fields)
		if bytes.Equal(fields["retryable"], []byte("null")) {
			return ErrInvalid
		}
		return v.Error.Validate()
	case "sign-request":
		var v SignRequest
		if DecodeStrict(data, &v) != nil || required(data, "server", "method", "path_query", "content_type", "body_sha256") != nil {
			return ErrInvalid
		}
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(data, &raw)
		if bytes.Equal(raw["content_type"], []byte("null")) {
			return ErrInvalid
		}
		if x, ok := raw["idempotency_key"]; ok && (bytes.Equal(x, []byte("null")) || v.IdempotencyKey == "") {
			return ErrInvalid
		}
		return v.Validate("read_write")
	case "sign-response":
		var v SignResponse
		if DecodeStrict(data, &v) != nil || v.HeaderName != "Nebartva-Request" || !validString(v.Attestation) || v.ExpiresAt <= 0 || v.ExpiresAt > MaxSafeInteger {
			return ErrInvalid
		}
		// The signing client's expected origin/path must also match this URL.
		i := strings.Index(v.URL, "/mcp/transfers/")
		if i < 0 || ValidateOrigin(v.URL[:i]) != nil {
			return ErrInvalid
		}
		for _, method := range []string{"GET", "PUT", "POST"} {
			if _, err := ParseRoute(method, v.URL[i:]); err == nil {
				return nil
			}
		}
		return ErrInvalid
	case "file-services":
		_, err := ParseFileServices(data)
		return err
	default:
		return ErrInvalid
	}
}
