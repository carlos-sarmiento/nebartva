package signerservice

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"

	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/securefile"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Version        string `yaml:"version"`
	SocketPath     string `yaml:"socket_path"`
	SignerID       string `yaml:"signer_id"`
	PrivateKeyFile string `yaml:"private_key_file,omitempty"`
	PrivateKeyPEM  Secret `yaml:"private_key_pem,omitempty"`
	// AttestationLifetime is the exp - iat of each attestation: whole
	// seconds from 30s to 60s (duration string).
	AttestationLifetime duration.Duration `yaml:"attestation_lifetime"`
	// FutureClockSkew tolerates local assertions issued up to this far in the
	// future: whole seconds from 0s (none) to 60s.
	FutureClockSkew     duration.Duration `yaml:"future_clock_skew"`
	MaximumRequestBytes int               `yaml:"maximum_request_bytes"`
	MaximumBodyBytes    int               `yaml:"maximum_body_bytes"`
	AuthorityURL        string            `yaml:"authority_url"`
	Runtimes            []RuntimeConfig   `yaml:"runtimes"`
}

type Secret string

func (Secret) String() string { return "[REDACTED]" }

type RuntimeConfig struct {
	ID          string   `yaml:"id"`
	AllowedUIDs []uint32 `yaml:"allowed_uids"`
}

func Load(path string) (*Config, error) {
	data, err := securefile.ReadProtected(path, 1024*1024)
	if err != nil {
		return nil, errors.New("signer configuration rejected")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg Config
	if decoder.Decode(&cfg) != nil {
		return nil, errors.New("signer configuration rejected")
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) || cfg.Validate() != nil {
		return nil, errors.New("signer configuration rejected")
	}
	return &cfg, nil
}

func (c *Config) Validate() error {
	var problems []error
	hasKeyFile := c.PrivateKeyFile != ""
	hasInlineKey := c.PrivateKeyPEM != ""
	if c.Version != requestattestation.SignerProtocolVersion || c.SocketPath == "" || !filepath.IsAbs(c.SocketPath) || filepath.Clean(c.SocketPath) != c.SocketPath || !requestattestation.ValidID(c.SignerID) || hasKeyFile == hasInlineKey || (hasKeyFile && !filepath.IsAbs(c.PrivateKeyFile)) {
		problems = append(problems, errors.New("version, absolute socket path, signer_id, and exactly one private key source are required"))
	}
	lifetime, wholeLifetime := c.AttestationLifetime.WholeSeconds()
	skew, wholeSkew := c.FutureClockSkew.WholeSeconds()
	if !wholeLifetime || lifetime < 30 || lifetime > 60 || !wholeSkew || skew < 0 || skew > 60 || c.MaximumRequestBytes < 1024 || c.MaximumRequestBytes > 32*1024*1024 || c.MaximumBodyBytes < 0 || c.MaximumBodyBytes > requestattestation.MaximumBodyBytes || c.MaximumBodyBytes+32*1024 > c.MaximumRequestBytes {
		problems = append(problems, errors.New("signer bounds are invalid"))
	}
	origin, err := url.Parse(c.AuthorityURL)
	if err != nil || origin.Scheme != "https" || origin.Hostname() == "" || origin.Opaque != "" || origin.ForceQuery || origin.User != nil || origin.RawQuery != "" || origin.Fragment != "" || (origin.Path != "" && origin.Path != "/") {
		problems = append(problems, errors.New("HTTPS authority origin is required"))
	}
	runtimes := map[string]bool{}
	for _, runtime := range c.Runtimes {
		if !requestattestation.ValidID(runtime.ID) || runtimes[runtime.ID] || len(runtime.AllowedUIDs) == 0 {
			problems = append(problems, fmt.Errorf("runtime %q is invalid", runtime.ID))
		}
		runtimes[runtime.ID] = true
	}
	if len(runtimes) == 0 {
		problems = append(problems, errors.New("at least one local runtime is required"))
	}
	return errors.Join(problems...)
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, string, error) {
	data, err := securefile.ReadProtected(path, 16*1024)
	if err != nil {
		return nil, "", errors.New("signer key rejected")
	}
	return parsePrivateKey(data)
}

func LoadConfiguredPrivateKey(cfg *Config) (ed25519.PrivateKey, string, error) {
	if cfg == nil || (cfg.PrivateKeyFile == "") == (cfg.PrivateKeyPEM == "") {
		return nil, "", errors.New("signer key rejected")
	}
	if cfg.PrivateKeyFile != "" {
		return LoadPrivateKey(cfg.PrivateKeyFile)
	}
	return parsePrivateKey([]byte(cfg.PrivateKeyPEM))
}

func parsePrivateKey(data []byte) (ed25519.PrivateKey, string, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 || block.Type != "PRIVATE KEY" {
		return nil, "", errors.New("signer key rejected")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok || len(key) != ed25519.PrivateKeySize {
		return nil, "", errors.New("signer key rejected")
	}
	return key, requestattestation.KeyID(key.Public().(ed25519.PublicKey)), nil
}
