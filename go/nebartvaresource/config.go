package nebartvaresource

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const (
	// DefaultTimeout is the authority call deadline when timeout is omitted.
	DefaultTimeout = 5 * time.Second
	// MaximumTimeout is the largest accepted timeout.
	MaximumTimeout = 30 * time.Second

	minimumTokenBytes = 32
	maximumTokenBytes = 4096
	// MaximumCAFileBytes is the largest accepted ca_file.
	MaximumCAFileBytes = 1024 * 1024
)

var serviceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Secret holds a token. Every string, Go-syntax, JSON, and text form is
// redacted; only [Secret.Value] returns the token.
type Secret struct{ value string }

// NewSecret wraps a token value.
func NewSecret(value string) Secret { return Secret{value: value} }

// Value returns the token.
func (s Secret) Value() string { return s.value }

// IsZero reports whether the secret is empty.
func (s Secret) IsZero() bool { return s.value == "" }

func (Secret) String() string   { return "[REDACTED]" }
func (Secret) GoString() string { return "[REDACTED]" }

// MarshalJSON writes a redacted placeholder, never the token.
func (Secret) MarshalJSON() ([]byte, error) { return []byte(`"[REDACTED]"`), nil }

// MarshalText writes a redacted placeholder, never the token.
func (Secret) MarshalText() ([]byte, error) { return []byte("[REDACTED]"), nil }

// Config is the validated nebartva block.
//
// It decodes from YAML (gopkg.in/yaml.v3 and v2 call [Config.UnmarshalYAML])
// and JSON, so a service can embed it in its own configuration type:
//
//	type ServiceConfig struct {
//		Nebartva nebartvaresource.Config `yaml:"nebartva"`
//	}
//
// Decoding applies every rule of [LoadConfig] and reads token files with the
// default reader.
type Config struct {
	// AuthorityURL is kept as configured; endpoints are appended after one
	// trailing slash is removed, so a path prefix is preserved.
	AuthorityURL    string
	ServiceID       string
	ServiceToken    Secret
	ValidationToken Secret
	Timeout         time.Duration
	// CAFile is the optional ca_file path; CAPEM is its PEM bundle, read
	// once at load. Its roots are added to, not replacing, the system roots
	// of the authority transport.
	CAFile string
	CAPEM  []byte
}

func (c Config) String() string {
	return fmt.Sprintf("nebartvaresource.Config{AuthorityURL:%q ServiceID:%q ServiceToken:[REDACTED] ValidationToken:[REDACTED] Timeout:%s}", c.AuthorityURL, c.ServiceID, c.Timeout)
}

func (c Config) GoString() string { return c.String() }

// MarshalJSON writes the block with redacted tokens.
func (c Config) MarshalJSON() ([]byte, error) {
	value := map[string]string{
		"authority_url":    c.AuthorityURL,
		"service_id":       c.ServiceID,
		"service_token":    "[REDACTED]",
		"validation_token": "[REDACTED]",
		"timeout":          formatDuration(c.Timeout),
	}
	if c.CAFile != "" {
		value["ca_file"] = c.CAFile
	}
	return json.Marshal(value)
}

func formatDuration(value time.Duration) string {
	if value%time.Second == 0 {
		return fmt.Sprintf("%ds", value/time.Second)
	}
	return fmt.Sprintf("%dms", value/time.Millisecond)
}

// UnmarshalYAML decodes the block through a YAML library's unmarshal
// callback (the interface yaml.v2 defines and yaml.v3 still honors), so this
// package needs no YAML dependency.
func (c *Config) UnmarshalYAML(unmarshal func(any) error) error {
	var raw map[string]any
	if err := unmarshal(&raw); err != nil {
		return configInvalid("the nebartva block must be a mapping")
	}
	loaded, err := LoadConfig(raw)
	if err != nil {
		return err
	}
	*c = *loaded
	return nil
}

// UnmarshalJSON decodes the block from a JSON object.
func (c *Config) UnmarshalJSON(data []byte) error {
	value, err := decodeStrict(data)
	if err != nil {
		return configInvalid("the nebartva block must be a JSON object without duplicate members")
	}
	raw, ok := value.(map[string]any)
	if !ok {
		return configInvalid("the nebartva block must be a JSON object")
	}
	loaded, err := LoadConfig(raw)
	if err != nil {
		return err
	}
	*c = *loaded
	return nil
}

// TokenFileReader reads a token file named by service_token_file or
// validation_token_file. The path is already known to be absolute.
type TokenFileReader func(path string) ([]byte, error)

// LoadOption customizes [LoadConfig].
type LoadOption func(*loadOptions)

type loadOptions struct{ readFile, readCAFile TokenFileReader }

// WithTokenFileReader replaces the token file reader, for example to read
// from an embedded secret store in tests.
func WithTokenFileReader(reader TokenFileReader) LoadOption {
	return func(options *loadOptions) { options.readFile = reader }
}

// WithCAFileReader replaces the ca_file reader.
func WithCAFileReader(reader TokenFileReader) LoadOption {
	return func(options *loadOptions) { options.readCAFile = reader }
}

// ReadCAFile is the default ca_file reader: the path must name a regular,
// non-empty file of at most [MaximumCAFileBytes].
func ReadCAFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("ca_file is not readable")
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("ca_file must be a regular, non-empty file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("ca_file is not readable")
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, MaximumCAFileBytes+1))
}

// CheckCAPEM reports whether data is a ca_file bundle: at most
// [MaximumCAFileBytes] holding at least one PEM CERTIFICATE block, each of
// which parses as an X.509 certificate.
func CheckCAPEM(data []byte) error {
	if len(data) == 0 || len(data) > MaximumCAFileBytes {
		return errors.New("ca_file must hold 1 byte to 1 MiB of PEM")
	}
	certificates := 0
	for rest := data; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return errors.New("ca_file holds an invalid certificate")
		}
		certificates++
	}
	if certificates == 0 {
		return errors.New("ca_file must hold PEM CERTIFICATE blocks")
	}
	return nil
}

// ReadTokenFile is the default [TokenFileReader]: the path must name a
// regular, non-empty file. No owner or mode policy is applied, because
// containers run as arbitrary UIDs.
func ReadTokenFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("token file is not readable")
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, errors.New("token file must be a regular, non-empty file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("token file is not readable")
	}
	defer file.Close()
	// A token is at most 4096 bytes plus one CRLF; anything longer is invalid
	// regardless of the rest, so the read is bounded.
	data, err := io.ReadAll(io.LimitReader(file, maximumTokenBytes+3))
	if err != nil {
		return nil, errors.New("token file is not readable")
	}
	return data, nil
}

var configKeys = map[string]bool{
	"authority_url":         true,
	"service_id":            true,
	"service_token":         true,
	"service_token_file":    true,
	"validation_token":      true,
	"validation_token_file": true,
	"timeout":               true,
	"ca_file":               true,
}

// LoadConfig validates a decoded nebartva mapping (from YAML or JSON). Every
// failure is a config_invalid [*Error] naming the offending key, never a
// secret value.
//
// Rules: unknown keys (including the retired timeout_seconds) are errors;
// authority_url is https with a host and without credentials, query, or
// fragment; service_id matches [a-z0-9][a-z0-9_-]{0,63}; each token comes
// from exactly one of the inline key and its _file key, is 32 to 4096
// visible ASCII characters, and a token file (absolute path, read once) loses
// one trailing LF or CRLF and nothing else; timeout is a duration string above
// 0s and at most 30s, default 5s.
func LoadConfig(raw map[string]any, options ...LoadOption) (*Config, error) {
	settings := loadOptions{readFile: ReadTokenFile, readCAFile: ReadCAFile}
	for _, option := range options {
		option(&settings)
	}
	if raw == nil {
		return nil, configInvalid("the nebartva block is missing")
	}
	for key := range raw {
		if !configKeys[key] {
			return nil, configInvalid(fmt.Sprintf("unknown key %q", key))
		}
	}
	authority, ok := raw["authority_url"].(string)
	if !ok || !validAuthorityURL(authority) {
		return nil, configInvalid("authority_url must be an https URL with a host and without credentials, query, or fragment")
	}
	serviceID, ok := raw["service_id"].(string)
	if !ok || !serviceIDPattern.MatchString(serviceID) {
		return nil, configInvalid("service_id must match [a-z0-9][a-z0-9_-]{0,63}")
	}
	serviceToken, err := loadToken(raw, "service_token", settings.readFile)
	if err != nil {
		return nil, err
	}
	validationToken, err := loadToken(raw, "validation_token", settings.readFile)
	if err != nil {
		return nil, err
	}
	timeout := DefaultTimeout
	if value, present := raw["timeout"]; present {
		text, ok := value.(string)
		if !ok {
			return nil, configInvalid("timeout must be a duration string such as 5s")
		}
		timeout, err = ParseDuration(text)
		if err != nil {
			return nil, configInvalid("timeout must be a duration string such as 5s")
		}
		if timeout <= 0 || timeout > MaximumTimeout {
			return nil, configInvalid("timeout must be above 0s and at most 30s")
		}
	}
	config := &Config{
		AuthorityURL:    authority,
		ServiceID:       serviceID,
		ServiceToken:    NewSecret(serviceToken),
		ValidationToken: NewSecret(validationToken),
		Timeout:         timeout,
	}
	if value, present := raw["ca_file"]; present {
		path, ok := value.(string)
		if !ok || !filepath.IsAbs(path) {
			return nil, configInvalid("ca_file must be an absolute path")
		}
		data, err := settings.readCAFile(path)
		if err != nil {
			return nil, configInvalid("ca_file must name a readable, regular, non-empty file")
		}
		if err := CheckCAPEM(data); err != nil {
			return nil, configInvalid(err.Error())
		}
		config.CAFile, config.CAPEM = path, data
	}
	return config, nil
}

func validAuthorityURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return parsed.Scheme == "https" && parsed.Hostname() != "" && parsed.User == nil &&
		parsed.RawQuery == "" && !parsed.ForceQuery && parsed.Fragment == "" &&
		!strings.Contains(raw, "#") && parsed.Opaque == ""
}

func loadToken(raw map[string]any, key string, readFile TokenFileReader) (string, error) {
	inline, hasInline := raw[key]
	file, hasFile := raw[key+"_file"]
	if hasInline == hasFile {
		return "", configInvalid(fmt.Sprintf("exactly one of %s and %s_file is required", key, key))
	}
	var token string
	if hasInline {
		text, ok := inline.(string)
		if !ok {
			return "", configInvalid(key + " must be a string")
		}
		token = text
	} else {
		path, ok := file.(string)
		if !ok || !filepath.IsAbs(path) {
			return "", configInvalid(key + "_file must be an absolute path")
		}
		data, err := readFile(path)
		if err != nil || len(data) == 0 {
			return "", configInvalid(key + "_file must name a readable, regular, non-empty file")
		}
		if bytes.HasSuffix(data, []byte("\r\n")) {
			data = data[:len(data)-2]
		} else if bytes.HasSuffix(data, []byte("\n")) {
			data = data[:len(data)-1]
		}
		token = string(data)
	}
	if !validToken(token) {
		return "", configInvalid(key + " must be 32 to 4096 visible ASCII characters")
	}
	return token, nil
}

func validToken(token string) bool {
	if len(token) < minimumTokenBytes || len(token) > maximumTokenBytes {
		return false
	}
	for i := 0; i < len(token); i++ {
		if token[i] < 0x21 || token[i] > 0x7e {
			return false
		}
	}
	return true
}

func (c *Config) endpoint(path string) string {
	return strings.TrimSuffix(c.AuthorityURL, "/") + path
}
