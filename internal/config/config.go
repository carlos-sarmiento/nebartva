package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/principal"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

// runtimeIDPattern matches the runtime IDs that signed assertions may carry.
var runtimeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type Config struct {
	Server             ServerConfig              `yaml:"server"`
	Identity           IdentityConfig            `yaml:"identity"`
	RequestAttestation *RequestAttestationConfig `yaml:"request_attestation,omitempty"`
	Requests           RequestConfig             `yaml:"requests"`
	Audit              AuditConfig               `yaml:"audit"`
	Authorization      AuthorizationConfig       `yaml:"authorization,omitempty"`
	// Browser trusts the auth gateway's verified human identity for the operator
	// UI (browser, service without users).
	Browser BrowserConfig `yaml:"browser"`
	// LegacyOperator only detects the retired operator block, which trusted
	// a forwarded email header and a subject allowlist. Its presence fails
	// validation instead of being silently ignored.
	LegacyOperator  any             `yaml:"operator,omitempty"`
	ApprovalReaders ApprovalReaders `yaml:"approval_readers,omitempty"`
	Channels        ChannelConfig   `yaml:"channels"`
	// Agents is a legacy one-time import source. Runtime registrations live in SQLite.
	Agents           []AgentConfig           `yaml:"agents,omitempty"`
	PrincipalIssuers []PrincipalIssuerConfig `yaml:"principal_issuers,omitempty"`
	// Services is a legacy import source. Durable service registrations own runtime state.
	Services []ServiceConfig `yaml:"services,omitempty"`
}

type ServerConfig struct {
	PublicBind   string `yaml:"public_bind"`
	ServiceBind  string `yaml:"service_bind"`
	DataDir      string `yaml:"data_dir"`
	PublicOrigin string `yaml:"public_origin"`
}

// Origin is the public origin exactly as a browser emits it in an Origin
// header. Validation admits public_origin only in that serialization, with
// at most one trailing "/" (see BrowserOrigin), so the only difference left
// is that slash. Request headers are compared to this value byte for byte and
// are never normalised themselves.
func (s ServerConfig) Origin() string {
	return strings.TrimSuffix(s.PublicOrigin, "/")
}

// BrowserOrigin reports the serialization a browser emits in an Origin header
// for an HTTPS origin given as a URL, following the WHATWG URL host parser and
// serializer: "https://", then the host, then the port only when it is not 443,
// and no path. An IPv4 host in any form a browser accepts (shortened, octal,
// hex, a trailing dot) becomes dotted decimal; an IPv6 host becomes lowercase
// compressed hex in brackets, including IPv4-mapped addresses (never dotted);
// a DNS name is lowercased and keeps a trailing dot, because the absolute name
// is a different origin from the relative one. Startup validation requires
// public_origin to equal this (ignoring one trailing "/"), so the
// configuration and the MCP Origin comparison agree on one spelling.
func BrowserOrigin(raw string) (string, bool) {
	origin, err := url.Parse(raw)
	if err != nil || origin.Scheme != "https" || origin.Opaque != "" || origin.User != nil ||
		(origin.Path != "" && origin.Path != "/") || origin.RawPath != "" || origin.RawQuery != "" || origin.ForceQuery ||
		origin.Fragment != "" || origin.Hostname() == "" {
		return "", false
	}
	host, ok := browserHost(origin.Hostname())
	if !ok {
		return "", false
	}
	// A browser reads the port as a decimal number, so leading zeros are not
	// part of the origin it emits ("08443" is 8443) and an empty port is the
	// default. Startup validation then refuses those spellings by naming this
	// serialization, rather than with a generic error.
	if port := origin.Port(); port != "" {
		digits := strings.TrimLeft(port, "0")
		if digits == "" {
			digits = "0"
		}
		number, err := strconv.Atoi(digits)
		if strings.Trim(port, "0123456789") != "" || len(digits) > 5 || err != nil || number < 1 || number > 65535 {
			return "", false
		}
		if number != 443 {
			host += ":" + strconv.Itoa(number)
		}
	}
	return "https://" + host, true
}

func browserHost(host string) (string, bool) {
	if strings.Contains(host, ":") {
		address, err := netip.ParseAddr(host)
		if err != nil || address.Zone() != "" || !address.Is6() {
			return "", false
		}
		return "[" + whatwgIPv6(address.As16()) + "]", true
	}
	if !isASCII(host) || forbiddenDomainCodePoint(host) {
		return "", false
	}
	host = strings.ToLower(host)
	if endsInNumber(host) {
		address, ok := whatwgIPv4(host)
		if !ok {
			return "", false
		}
		return address, true
	}
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	for _, label := range labels {
		if label == "" {
			return "", false
		}
	}
	return host, true
}

// forbiddenDomainCodePoint reports a WHATWG forbidden domain code point: a
// forbidden host code point (NUL, tab, LF, CR, space, # / : < > ? @ [ \ ] ^ |),
// any other C0 control, %, or DEL. A browser's URL parser refuses a domain
// holding one, so no Origin can carry it. (":" only reaches here outside an
// IPv6 literal.)
func forbiddenDomainCodePoint(host string) bool {
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f || strings.IndexByte("#%/:<>?@[\\]^|", c) >= 0 {
			return true
		}
	}
	return false
}

// endsInNumber is the WHATWG "ends in a number" check: a host whose last label
// (ignoring one trailing empty label) is numeric is parsed as IPv4.
func endsInNumber(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last == "" {
		return false
	}
	// Syntax only, never range: a part too large for any integer type
	// (0xfffffffffffffffffffff) still ends in a number, and whatwgIPv4 then
	// refuses it, as a browser does.
	if strings.Trim(last, "0123456789") == "" {
		return true
	}
	return len(last) >= 2 && (last[:2] == "0x" || last[:2] == "0X") && strings.Trim(last[2:], "0123456789abcdefABCDEF") == ""
}

func ipv4Number(part string) (uint64, bool) {
	base := 10
	switch {
	case len(part) >= 2 && (part[:2] == "0x" || part[:2] == "0X"):
		part, base = part[2:], 16
		if part == "" {
			return 0, true
		}
	case len(part) >= 2 && part[0] == '0':
		part, base = part[1:], 8
	}
	if part == "" {
		return 0, false
	}
	value, err := strconv.ParseUint(part, base, 64)
	return value, err == nil
}

// whatwgIPv4 parses an IPv4 host the way a browser does and returns it in
// dotted decimal.
func whatwgIPv4(host string) (string, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	if len(parts) > 4 {
		return "", false
	}
	numbers := make([]uint64, len(parts))
	for i, part := range parts {
		number, ok := ipv4Number(part)
		if !ok {
			return "", false
		}
		numbers[i] = number
	}
	for _, number := range numbers[:len(numbers)-1] {
		if number > 255 {
			return "", false
		}
	}
	last := numbers[len(numbers)-1]
	if last >= uint64(1)<<(8*(5-len(numbers))) {
		return "", false
	}
	value := last
	for i, number := range numbers[:len(numbers)-1] {
		value += number << (8 * (3 - i))
	}
	return fmt.Sprintf("%d.%d.%d.%d", value>>24, value>>16&0xff, value>>8&0xff, value&0xff), true
}

// whatwgIPv6 serializes an IPv6 address the way a browser does: lowercase hex
// pieces without leading zeros, the first longest run of two or more zero
// pieces compressed to "::", and never an embedded dotted IPv4 part.
func whatwgIPv6(address [16]byte) string {
	var pieces [8]uint16
	for i := range pieces {
		pieces[i] = uint16(address[2*i])<<8 | uint16(address[2*i+1])
	}
	start, length := -1, 1
	for i := 0; i < 8; {
		if pieces[i] != 0 {
			i++
			continue
		}
		j := i
		for j < 8 && pieces[j] == 0 {
			j++
		}
		if j-i > length {
			start, length = i, j-i
		}
		i = j
	}
	var out strings.Builder
	for i := 0; i < 8; i++ {
		if i == start {
			out.WriteString("::")
			i += length - 1
			continue
		}
		if out.Len() > 0 && !strings.HasSuffix(out.String(), ":") {
			out.WriteByte(':')
		}
		out.WriteString(strconv.FormatUint(uint64(pieces[i]), 16))
	}
	return out.String()
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}

// Durations are strings such as 30s; see the duration package.
type IdentityConfig struct {
	// TokenMaxAge must be 1h in V1.
	TokenMaxAge duration.Duration `yaml:"token_max_age"`
	// FutureClockSkew tolerates identity proofs issued up to this far in the
	// future: whole seconds from 0s (none) to 5m.
	FutureClockSkew       duration.Duration `yaml:"future_clock_skew"`
	SessionFingerprintKey Secret            `yaml:"session_fingerprint_key"`
}

type RequestAttestationConfig struct {
	// FutureClockSkew tolerates request attestations issued up to this far in
	// the future: whole seconds from 0s (none) to 60s.
	FutureClockSkew      duration.Duration     `yaml:"future_clock_skew"`
	ReplayFingerprintKey Secret                `yaml:"replay_fingerprint_key"`
	Signers              []RequestSignerConfig `yaml:"signers"`
}

type RequestSignerConfig struct {
	AllowRelay      bool     `yaml:"allow_relay,omitempty" json:"allow_relay"`
	ID              string   `yaml:"id" json:"id"`
	Enabled         bool     `yaml:"enabled" json:"enabled"`
	PublicKeys      []string `yaml:"public_keys" json:"public_keys"`
	AllowedAgents   []string `yaml:"allowed_agents" json:"allowed_agents"`
	AllowedRuntimes []string `yaml:"allowed_runtimes" json:"allowed_runtimes"`
}

type RequestConfig struct {
	// Lifetime is the pending-request window in whole seconds. 0s, or an
	// omitted key, means pending requests never expire on their own.
	Lifetime               duration.Duration `yaml:"lifetime"`
	MaximumPurposeBytes    int               `yaml:"maximum_purpose_bytes"`
	MaximumPayloadBytes    int               `yaml:"maximum_payload_bytes"`
	MaximumPayloadDepth    int               `yaml:"maximum_payload_depth"`
	MaximumApprovalOptions int               `yaml:"maximum_approval_options"`
	// ValidationTimeout bounds one service validation callback: whole
	// seconds from 5s to 45s. An omitted key means 30s; 0s is rejected.
	ValidationTimeout *duration.Duration `yaml:"validation_timeout,omitempty"`
}

type AuditConfig struct {
	// AuthorizationRetention must be 90d.
	AuthorizationRetention duration.Duration `yaml:"authorization_retention"`
	PruneBatchSize         int               `yaml:"prune_batch_size"`
	ExcludedEventServices  []string          `yaml:"excluded_event_services"`
}

// AuthorizationConfig controls online authorization checks.
type AuthorizationConfig struct {
	// RejectAgentScopeChecks denies every authorization check that explicitly
	// asks with scope "agent" with reason agent_scope_rejected. It defaults to
	// false so services that still send the deprecated agent-only ask keep
	// working; enable it once every service asks by session.
	RejectAgentScopeChecks bool `yaml:"reject_agent_scope_checks"`
}

// BrowserConfig selects the auth gateway's verified human identity for the
// operator UI on the public listener. Nebartva has no users of its own: the
// exact TrustedProxyIPs socket peer is the only trust boundary for the
// gateway's X-Auth-* headers; the request Host is never compared. A human is
// admitted only when X-Auth-Groups contains one of AllowedGroups.
type BrowserConfig struct {
	// Host names the operator UI (lowercase, optional non-default port). It
	// is not matched against the request Host; browser writes must carry the
	// Origin https://<Host>, so it still fixes the CSRF same-origin check and
	// any generated links. Configure the host the proxy routes here.
	Host string `yaml:"host"`
	// Issuer is compared exactly with X-Auth-Issuer.
	Issuer string `yaml:"issuer"`
	// TrustedProxyIPs are the exact socket peer addresses of the reverse
	// proxy that runs the gateway's ForwardAuth. Forwarded client addresses
	// never count.
	TrustedProxyIPs []string `yaml:"trusted_proxy_ips"`
	// AllowedGroups lists the identity provider groups whose members may use the
	// operator UI, matched exactly and case-sensitively. There is no default:
	// an empty list admits nobody, so validation refuses it.
	AllowedGroups []string `yaml:"allowed_groups"`
}

// MaxAllowedGroups bounds browser.allowed_groups and X-Auth-Groups.
const MaxAllowedGroups = 32

// MaxIdentityValueBytes bounds every gateway identity value Nebartva accepts.
const MaxIdentityValueBytes = 2048

var groupNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// ValidGroupName reports whether value is a well-formed gateway group name.
func ValidGroupName(value string) bool { return groupNamePattern.MatchString(value) }

// ValidIdentityValue reports whether value is a usable gateway identity
// value: nonempty, bounded, printable ASCII, and without surrounding spaces.
func ValidIdentityValue(value string) bool {
	if value == "" || len(value) > MaxIdentityValueBytes || strings.TrimSpace(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x20 || value[i] > 0x7e {
			return false
		}
	}
	return true
}

// Origin is the exact browser origin of the operator UI.
func (b BrowserConfig) Origin() string { return "https://" + b.Host }

func (b BrowserConfig) validate() []error {
	var problems []error
	if b.Host == "" || !ValidCallbackOrigin(b.Origin()) {
		problems = append(problems, errors.New("browser host must be a lowercase host name with an optional non-default port, without scheme or path"))
	}
	issuer, err := url.Parse(b.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || !ValidIdentityValue(b.Issuer) {
		problems = append(problems, errors.New("browser issuer must be an HTTPS issuer URL without credentials, query, or fragment"))
	}
	if len(b.TrustedProxyIPs) == 0 {
		problems = append(problems, errors.New("browser trusted_proxy_ips must list the exact reverse proxy peer address"))
	}
	seenProxies := map[netip.Addr]bool{}
	for _, raw := range b.TrustedProxyIPs {
		address, err := netip.ParseAddr(raw)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.String() != raw {
			problems = append(problems, fmt.Errorf("browser trusted_proxy_ips entry %q must be a single canonical IP address, not a network", raw))
			continue
		}
		if seenProxies[address.Unmap()] {
			problems = append(problems, fmt.Errorf("browser trusted_proxy_ips lists %q more than once", raw))
		}
		seenProxies[address.Unmap()] = true
	}
	if len(b.AllowedGroups) == 0 {
		problems = append(problems, errors.New("browser allowed_groups must list at least one identity provider group; an empty list admits nobody"))
	}
	if len(b.AllowedGroups) > MaxAllowedGroups {
		problems = append(problems, fmt.Errorf("browser allowed_groups may list at most %d groups", MaxAllowedGroups))
	}
	seenGroups := map[string]bool{}
	for _, group := range b.AllowedGroups {
		if !ValidGroupName(group) {
			problems = append(problems, fmt.Errorf("browser allowed_groups entry %q must be 1-64 letters, digits, '.', '_', ':' or '-'", group))
		} else if seenGroups[group] {
			problems = append(problems, fmt.Errorf("browser allowed_groups lists %q more than once", group))
		}
		seenGroups[group] = true
	}
	return problems
}

type ChannelConfig struct {
	Ikat     *IkatConfig     `yaml:"ikat"`
	Webhooks []WebhookConfig `yaml:"webhooks"`
}

// MinimumWebhookSecretBytes is the shortest accepted webhook signing secret.
const MinimumWebhookSecretBytes = 32

// WebhookConfig is one signed approval-notification endpoint. Approval proofs
// name it as {"adapter":"webhook","target":"<id>"}.
type WebhookConfig struct {
	ID  string `yaml:"id"`
	URL string `yaml:"url"`
	// SigningSecret keys the HMAC-SHA256 signature; its bytes are the key.
	SigningSecret Secret `yaml:"signing_secret"`
	// OperatorURL is the operator UI base for links in notifications, for
	// example https://nebartva.example.test/operator. Omitted, it is
	// server.public_origin followed by /operator.
	OperatorURL string `yaml:"operator_url"`
}

var webhookIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// ValidWebhookID reports whether value can name a webhook: the same shape an
// approval proof's webhook target must have.
func ValidWebhookID(value string) bool { return webhookIDPattern.MatchString(value) }

// validateWebhooks never echoes a URL or secret: a receiver URL may carry
// a credential of its own.
func validateWebhooks(webhooks []WebhookConfig) []error {
	var problems []error
	seen := map[string]bool{}
	for index, webhook := range webhooks {
		name := fmt.Sprintf("channels.webhooks[%d]", index)
		if !ValidWebhookID(webhook.ID) {
			problems = append(problems, fmt.Errorf("%s id must be 1-64 lowercase letters, digits, '-' or '_', starting with a letter or digit", name))
		} else if seen[webhook.ID] {
			problems = append(problems, fmt.Errorf("channels.webhooks lists id %q more than once", webhook.ID))
		} else {
			name = fmt.Sprintf("channels.webhooks %q", webhook.ID)
		}
		seen[webhook.ID] = true
		if !validWebhookURL(webhook.URL, true) {
			problems = append(problems, fmt.Errorf("%s url must be an HTTPS URL without credentials or fragment", name))
		}
		if len(webhook.SigningSecret.Value()) < MinimumWebhookSecretBytes {
			problems = append(problems, fmt.Errorf("%s signing_secret must be at least %d bytes", name, MinimumWebhookSecretBytes))
		}
		if webhook.OperatorURL != "" && !validWebhookURL(webhook.OperatorURL, false) {
			problems = append(problems, fmt.Errorf("%s operator_url must be an HTTPS URL without credentials, query, or fragment", name))
		}
	}
	return problems
}

// validWebhookURL accepts an absolute HTTPS URL of at most 2048 bytes. Any
// host is allowed, private addresses included.
func validWebhookURL(value string, allowQuery bool) bool {
	if value == "" || len(value) > 2048 || strings.ContainsAny(value, "\r\n\t ") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawFragment != "" || strings.Contains(value, "#") {
		return false
	}
	return allowQuery || (parsed.RawQuery == "" && !parsed.ForceQuery)
}

type IkatConfig struct {
	BaseURL         string   `yaml:"base_url"`
	BotUserID       string   `yaml:"bot_user_id"`
	BotToken        Secret   `yaml:"bot_token"`
	ApproverUserIDs []string `yaml:"approver_user_ids"`
}

type AgentConfig struct {
	ID         string   `yaml:"id"`
	Enabled    bool     `yaml:"enabled"`
	PublicKeys []string `yaml:"public_keys"`
}

// PrincipalIssuerConfig lets one key set sign identity proofs for every
// agent ID under AgentIDPrefix, asserting only RuntimeID. Those principals
// are not registered agents and have no keys of their own.
type PrincipalIssuerConfig struct {
	ID            string   `yaml:"id" json:"id"`
	Enabled       bool     `yaml:"enabled" json:"enabled"`
	PublicKeys    []string `yaml:"public_keys" json:"public_keys"`
	AgentIDPrefix string   `yaml:"agent_id_prefix" json:"agent_id_prefix"`
	RuntimeID     string   `yaml:"runtime_id" json:"runtime_id"`
}

type ServiceConfig struct {
	ID            string   `yaml:"id"`
	DisplayName   string   `yaml:"display_name"`
	Enabled       bool     `yaml:"enabled"`
	ServiceTokens []Secret `yaml:"service_tokens"`
	// CallbackOrigin is the service's HTTPS origin (scheme and host, with an
	// optional port). Nebartva derives both callbacks from it, so a service
	// cannot choose its own callback paths: see ValidationCallbackURL and
	// RevocationCallbackURL.
	CallbackOrigin          string `yaml:"callback_origin"`
	ValidationCallbackToken Secret `yaml:"validation_callback_token"`
	// ExposeSessionID permits the service to ask for the raw session ID in
	// a verified principal (include_session_id). Default false.
	ExposeSessionID bool `yaml:"expose_session_id"`
	// ExposePrincipalOnDenial permits a relay service (a request signer with
	// allow_relay and the same ID) to ask for the verified principal on
	// denials too (include_principal_on_denial). Default false.
	ExposePrincipalOnDenial bool `yaml:"expose_principal_on_denial"`
	// ListAgents permits the service to read the registered agent IDs through
	// GET /v1/agents. Default false.
	ListAgents bool `yaml:"list_agents"`
	// LegacyValidationURL and LegacyRevocationURL only read registration
	// material sealed before schema 11, which stored full callback URLs.
	// They are never written and never read from YAML.
	LegacyValidationURL string `yaml:"-" json:"ValidationURL,omitempty"`
	LegacyRevocationURL string `yaml:"-" json:"RevocationURL,omitempty"`
}

// Fixed, well-known callback paths every resource service serves under its
// callback origin.
const (
	ValidationCallbackPath = "/.well-known/nebartva/validate"
	RevocationCallbackPath = "/.well-known/nebartva/revocations"
)

// ValidationCallbackURL is the grant-validation callback derived from a
// callback origin.
func ValidationCallbackURL(origin string) string { return origin + ValidationCallbackPath }

// RevocationCallbackURL is the revocation push target derived from a callback
// origin. Every service receives revocation pushes.
func RevocationCallbackURL(origin string) string { return origin + RevocationCallbackPath }

// ValidCallbackOrigin reports whether value is a canonical HTTPS origin:
// exactly "https://" followed by a lowercase host and an optional explicit,
// non-default port. Paths (even "/"), queries, fragments, credentials, and
// alternative spellings of the same origin are rejected, so each origin has
// exactly one stored form.
func ValidCallbackOrigin(value string) bool {
	if len(value) > 512 || !strings.HasPrefix(value, "https://") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Opaque != "" || parsed.User != nil || parsed.Host == "" || parsed.Hostname() == "" {
		return false
	}
	if value != "https://"+parsed.Host || parsed.Host != strings.ToLower(parsed.Host) {
		return false
	}
	if port := parsed.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 || number == 443 || strconv.Itoa(number) != port {
			return false
		}
	} else if strings.HasSuffix(parsed.Host, ":") {
		return false
	}
	return true
}

// CallbackOriginFromURL maps a legacy full callback URL to its canonical
// callback origin: scheme and host, with any path, query, and fragment
// dropped, the host lowercased, and a default :443 removed.
func CallbackOriginFromURL(value string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(value))
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Host == "" {
		return "", fmt.Errorf("callback URL %q is not a credential-free HTTPS URL", value)
	}
	host := strings.ToLower(parsed.Host)
	host = strings.TrimSuffix(host, ":443")
	origin := "https://" + host
	if !ValidCallbackOrigin(origin) {
		return "", fmt.Errorf("callback URL %q has no valid HTTPS origin", value)
	}
	return origin, nil
}

// UpgradeLegacyCallbacks converts material sealed before schema 11 to a
// callback origin. It reports whether the material carried legacy URLs; the
// legacy fields are always cleared.
func (s *ServiceConfig) UpgradeLegacyCallbacks() (bool, error) {
	legacy := s.LegacyValidationURL != "" || s.LegacyRevocationURL != ""
	if legacy && s.CallbackOrigin == "" {
		origin, err := CallbackOriginFromURL(s.LegacyValidationURL)
		if err != nil {
			return true, fmt.Errorf("service %q: %w", s.ID, err)
		}
		s.CallbackOrigin = origin
	}
	s.LegacyValidationURL, s.LegacyRevocationURL = "", ""
	return legacy, nil
}

// ApprovalReaders maps each stable reader ID to its dedicated credential for
// the metadata-only pending approvals feed. The token is presented
// as the route's bearer credential and is never interchangeable with a
// service, callback, agent, or operator credential. Readers are not humans and
// carry no operator subject. The retired list form, whose entries were merged
// with their overlay tokens by position, is rejected.
type ApprovalReaders map[string]ApprovalReaderConfig

// ApprovalReaderConfig holds one reader's credential. The reader ID is its key
// in ApprovalReaders.
type ApprovalReaderConfig struct {
	Token Secret `yaml:"token"`
}

// UnmarshalYAML decodes the reader map strictly. A custom decoder is needed to
// reject the retired list with a clear message, and node decoding does not
// inherit the file decoder's KnownFields, so reader fields are checked here.
// Errors never echo a credential.
func (r *ApprovalReaders) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.SequenceNode {
		return fmt.Errorf("line %d: approval_readers must be a map keyed by reader id (approval_readers: {<id>: {token: ...}}); the positional list form is retired", node.Line)
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: approval_readers must be a map keyed by reader id", node.Line)
	}
	readers := make(ApprovalReaders, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]
		if key.Kind != yaml.ScalarNode {
			return fmt.Errorf("line %d: approval reader id must be a scalar", key.Line)
		}
		id := key.Value
		if _, exists := readers[id]; exists {
			return fmt.Errorf("line %d: approval reader %q is listed more than once", key.Line, id)
		}
		if value.Kind != yaml.MappingNode {
			return fmt.Errorf("line %d: approval reader %q must be a mapping with a token", value.Line, id)
		}
		var reader ApprovalReaderConfig
		seenToken := false
		for j := 0; j+1 < len(value.Content); j += 2 {
			field, fieldValue := value.Content[j], value.Content[j+1]
			switch field.Value {
			case "token":
				if seenToken {
					return fmt.Errorf("line %d: approval reader %q token is listed more than once", field.Line, id)
				}
				seenToken = true
				if fieldValue.Kind != yaml.ScalarNode {
					return fmt.Errorf("line %d: approval reader %q token must be a scalar", fieldValue.Line, id)
				}
				if fieldValue.Tag != "!!null" {
					reader.Token = Secret(fieldValue.Value)
				}
			default:
				return fmt.Errorf("line %d: field %s not found in approval reader %q", field.Line, field.Value, id)
			}
		}
		readers[id] = reader
	}
	*r = readers
	return nil
}

// IDs returns the reader IDs in sorted order for deterministic validation.
func (r ApprovalReaders) IDs() []string {
	ids := make([]string, 0, len(r))
	for id := range r {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

type Secret string

func (Secret) String() string { return "[REDACTED]" }

func (s Secret) Value() string { return string(s) }

// Budget for one outbound service validation callback. A cold path pays DNS,
// TCP and TLS before the service is even reached, so the ceiling has to be
// generous: exceeding it fails the agent's grant request outright, and the
// failure is silent because no request row is ever created.
const (
	DefaultValidationTimeout = 30 * time.Second
	MinimumValidationTimeout = 5 * time.Second
	MaximumValidationTimeout = 45 * time.Second
)

// ValidationTimeout reports the configured callback budget. An omitted key
// means the default.
func (c *Config) ValidationTimeout() time.Duration {
	if c.Requests.ValidationTimeout == nil {
		return DefaultValidationTimeout
	}
	return c.Requests.ValidationTimeout.Std()
}

// RequestLifetimeSeconds reports the pending-request window in seconds; 0
// means pending requests never expire on their own.
func (c *Config) RequestLifetimeSeconds() int64 {
	seconds, _ := c.Requests.Lifetime.WholeSeconds()
	return seconds
}

// ExcludedEventServices reports the services whose authorization events are
// configured not to be persisted. Suppression covers only the audit row in
// authorization_events: the authorization decision itself, the replay claim
// that backs it, and the grants table are all unaffected.
func (c *Config) ExcludedEventServices() map[string]bool {
	excluded := make(map[string]bool, len(c.Audit.ExcludedEventServices))
	for _, id := range c.Audit.ExcludedEventServices {
		excluded[id] = true
	}
	return excluded
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read configuration: %w", err)
	}
	if len(data) > 1024*1024 {
		return nil, errors.New("read configuration: file exceeds 1048576 bytes")
	}
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode configuration: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode configuration: multiple YAML documents are not allowed")
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate checks static configuration. Bootstrap validates registry references
// separately, after loading the authoritative database registrations.
func (c *Config) Validate() error {
	var problems []error
	if c.Server.PublicBind == "" || c.Server.ServiceBind == "" || c.Server.DataDir == "" {
		problems = append(problems, errors.New("server public_bind, service_bind, and data_dir are required"))
	}
	if browser, ok := BrowserOrigin(c.Server.PublicOrigin); !ok {
		problems = append(problems, errors.New(`server public_origin must be an HTTPS origin without credentials, path, query, or fragment, written as a browser sends it in Origin, for example "https://nebartva.example.test" or "https://nebartva.example.test:8443"`))
	} else if c.Server.Origin() != browser {
		problems = append(problems, fmt.Errorf("server public_origin must be an HTTPS origin written as a browser sends it in Origin: use %q", browser))
	}
	if c.Identity.TokenMaxAge.Std() != time.Hour {
		problems = append(problems, errors.New("identity token_max_age must be 1h in V1"))
	}
	if !wholeSecondsWithin(c.Identity.FutureClockSkew, 0, 5*time.Minute) {
		problems = append(problems, errors.New("identity future_clock_skew must be whole seconds from 0s to 5m"))
	}
	key, keyErr := base64.RawURLEncoding.DecodeString(c.Identity.SessionFingerprintKey.Value())
	if keyErr != nil || len(key) < 32 {
		problems = append(problems, errors.New("identity session_fingerprint_key must be unpadded base64url encoding of at least 32 bytes"))
	}
	if _, whole := c.Requests.Lifetime.WholeSeconds(); !whole || c.Requests.Lifetime < 0 {
		problems = append(problems, errors.New("requests lifetime must be whole seconds, or 0s for no pending deadline"))
	}
	if c.Requests.MaximumPurposeBytes < 1 || c.Requests.MaximumPayloadBytes < 1 || c.Requests.MaximumPayloadDepth < 1 || c.Requests.MaximumApprovalOptions < 1 {
		problems = append(problems, errors.New("all request bounds must be positive"))
	}
	if c.Audit.AuthorizationRetention.Std() != 90*duration.Day {
		problems = append(problems, errors.New("audit authorization_retention must be 90d"))
	}
	if c.Audit.PruneBatchSize < 1 || c.Audit.PruneBatchSize > 10000 {
		problems = append(problems, errors.New("audit prune_batch_size must be between 1 and 10000"))
	}
	if timeout := c.Requests.ValidationTimeout; timeout != nil && !wholeSecondsWithin(*timeout, MinimumValidationTimeout, MaximumValidationTimeout) {
		problems = append(problems, fmt.Errorf("requests validation_timeout must be whole seconds from %s to %s, or omitted for %s", duration.Duration(MinimumValidationTimeout), duration.Duration(MaximumValidationTimeout), duration.Duration(DefaultValidationTimeout)))
	}
	seenExcluded := map[string]bool{}
	for _, id := range c.Audit.ExcludedEventServices {
		switch {
		case id == "":
			problems = append(problems, errors.New("audit excluded_event_services entries must not be empty"))
		case seenExcluded[id]:
			problems = append(problems, fmt.Errorf("audit excluded_event_services lists %q more than once", id))
		}
		seenExcluded[id] = true
	}
	if c.LegacyOperator != nil {
		problems = append(problems, errors.New("operator was replaced by browser: the X-Forwarded-User identity header and allowed_subjects are retired; configure browser host, issuer, trusted_proxy_ips, and allowed_groups"))
	}
	problems = append(problems, c.Browser.validate()...)
	seenAgents := map[string]bool{}
	for _, agent := range c.Agents {
		if !validID(agent.ID) || seenAgents[agent.ID] || len(agent.PublicKeys) == 0 {
			problems = append(problems, fmt.Errorf("agent %q must have a unique valid id and at least one public key", agent.ID))
		}
		seenAgents[agent.ID] = true
		for _, encoded := range agent.PublicKeys {
			if !signingkey.Valid(encoded) {
				problems = append(problems, fmt.Errorf("agent %q has an invalid public key (ML-DSA-65, or deprecated Ed25519)", agent.ID))
			}
		}
	}
	// principal_issuers are optional. Each prefix is "<id>." and may not
	// overlap another issuer's prefix or begin any ordinary agent ID, so an
	// agent ID resolves to exactly one of the agent registry or one issuer.
	seenIssuers := map[string]bool{}
	for index, issuer := range c.PrincipalIssuers {
		if !validID(issuer.ID) || seenIssuers[issuer.ID] || len(issuer.PublicKeys) == 0 {
			problems = append(problems, fmt.Errorf("principal issuer %q must have a unique valid id and at least one public key", issuer.ID))
		}
		seenIssuers[issuer.ID] = true
		for _, encoded := range issuer.PublicKeys {
			if !signingkey.Valid(encoded) {
				problems = append(problems, fmt.Errorf("principal issuer %q has an invalid public key (ML-DSA-65, or deprecated Ed25519)", issuer.ID))
			}
		}
		if issuer.AgentIDPrefix == "service." {
			problems = append(problems, fmt.Errorf("principal issuer %q may not use the reserved service. prefix of service identities", issuer.ID))
		}
		if !principal.ValidPrefix(issuer.AgentIDPrefix) {
			problems = append(problems, fmt.Errorf("principal issuer %q agent_id_prefix must be an identifier followed by one trailing dot", issuer.ID))
		}
		if !runtimeIDPattern.MatchString(issuer.RuntimeID) {
			problems = append(problems, fmt.Errorf("principal issuer %q requires a valid runtime_id", issuer.ID))
		}
		for _, other := range c.PrincipalIssuers[:index] {
			if issuer.AgentIDPrefix != "" && other.AgentIDPrefix != "" && (strings.HasPrefix(issuer.AgentIDPrefix, other.AgentIDPrefix) || strings.HasPrefix(other.AgentIDPrefix, issuer.AgentIDPrefix)) {
				problems = append(problems, fmt.Errorf("principal issuers %q and %q have overlapping agent_id_prefix values", other.ID, issuer.ID))
			}
		}
		for _, agent := range c.Agents {
			if issuer.AgentIDPrefix != "" && strings.HasPrefix(agent.ID, issuer.AgentIDPrefix) {
				problems = append(problems, fmt.Errorf("agent %q uses principal issuer %q agent_id_prefix", agent.ID, issuer.ID))
			}
		}
	}
	seenServices := map[string]bool{}
	serviceTokenOwners := map[string]string{}
	for _, service := range c.Services {
		if !validID(service.ID) || seenServices[service.ID] || service.DisplayName == "" {
			problems = append(problems, fmt.Errorf("service %q must have a unique valid id and display name", service.ID))
		}
		seenServices[service.ID] = true
		if service.ID == domain.AuthorityServiceID {
			problems = append(problems, fmt.Errorf("service id %q is reserved for the authority", service.ID))
		}
		if len(service.ServiceTokens) == 0 || service.ValidationCallbackToken.Value() == "" {
			problems = append(problems, fmt.Errorf("service %q requires service and callback credentials", service.ID))
		}
		for _, token := range append(append([]Secret{}, service.ServiceTokens...), service.ValidationCallbackToken) {
			if len(token.Value()) < 32 || len(token.Value()) > 4096 || strings.ContainsAny(token.Value(), "\r\n") {
				problems = append(problems, fmt.Errorf("service %q credential does not meet V1 bounds", service.ID))
			}
		}
		for _, token := range service.ServiceTokens {
			if owner, exists := serviceTokenOwners[token.Value()]; exists && owner != service.ID {
				problems = append(problems, fmt.Errorf("service %q reuses another service credential", service.ID))
			}
			serviceTokenOwners[token.Value()] = service.ID
		}
		if !ValidCallbackOrigin(service.CallbackOrigin) {
			problems = append(problems, fmt.Errorf("service %q callback_origin must be an HTTPS origin such as https://service.example (lowercase host and optional port only; no path, query, fragment, or credentials)", service.ID))
		}
	}
	// approval_readers are optional: an absent map keeps the pending
	// approvals feed disabled. Each reader has a unique id, and its credential
	// must be unique and must never overlap a service or callback credential.
	credentialOwners := map[string]string{}
	for _, service := range c.Services {
		for _, token := range service.ServiceTokens {
			credentialOwners[token.Value()] = "service " + service.ID
		}
		credentialOwners[service.ValidationCallbackToken.Value()] = "service " + service.ID + " callback"
	}
	readerOwners := map[string]string{}
	for _, id := range c.ApprovalReaders.IDs() {
		if !validID(id) {
			problems = append(problems, errors.New("approval reader must have a valid id"))
			continue
		}
		value := c.ApprovalReaders[id].Token.Value()
		if len(value) < 32 || len(value) > 4096 || strings.IndexFunc(value, func(r rune) bool {
			return !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '_' && r != '-'
		}) >= 0 {
			problems = append(problems, errors.New("approval reader credential does not meet V1 bounds"))
		} else if _, exists := credentialOwners[value]; exists {
			problems = append(problems, errors.New("approval reader reuses a service or callback credential"))
		} else if _, exists := readerOwners[value]; exists {
			problems = append(problems, errors.New("approval readers reuse a credential"))
		}
		readerOwners[value] = id
	}
	if attestation := c.RequestAttestation; attestation != nil {
		if !wholeSecondsWithin(attestation.FutureClockSkew, 0, time.Minute) {
			problems = append(problems, errors.New("request_attestation future_clock_skew must be whole seconds from 0s to 60s"))
		}
		key, err := base64.RawURLEncoding.DecodeString(attestation.ReplayFingerprintKey.Value())
		if err != nil || len(key) < 32 {
			problems = append(problems, errors.New("request_attestation replay_fingerprint_key must be unpadded base64url encoding of at least 32 bytes"))
		}
		seenSigners := map[string]bool{}
		for _, signer := range attestation.Signers {
			if !validID(signer.ID) || seenSigners[signer.ID] || len(signer.PublicKeys) == 0 || len(signer.AllowedRuntimes) == 0 {
				problems = append(problems, fmt.Errorf("request signer %q requires a unique id, keys, and runtimes", signer.ID))
			}
			seenSigners[signer.ID] = true
			for _, encoded := range signer.PublicKeys {
				if !signingkey.Valid(encoded) {
					problems = append(problems, fmt.Errorf("request signer %q has an invalid public key (ML-DSA-65, or deprecated Ed25519)", signer.ID))
				}
			}
			for _, runtimeID := range signer.AllowedRuntimes {
				if !validID(runtimeID) {
					problems = append(problems, fmt.Errorf("request signer %q has an invalid runtime", signer.ID))
				}
			}
		}
	}
	if ikat := c.Channels.Ikat; ikat != nil {
		base, err := url.Parse(ikat.BaseURL)
		if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" || base.Fragment != "" {
			problems = append(problems, errors.New("channels.ikat.base_url must be an HTTPS origin without credentials, query, or fragment"))
		}
		if ikat.BotUserID == "" || len(ikat.BotToken.Value()) < 32 || len(ikat.ApproverUserIDs) == 0 || strings.ContainsAny(ikat.BotToken.Value(), "\r\n") {
			problems = append(problems, errors.New("channels.ikat bot_user_id, bot_token, and approver_user_ids are required"))
		}
	}
	problems = append(problems, validateWebhooks(c.Channels.Webhooks)...)
	return errors.Join(problems...)
}

// ValidateServiceReferences runs after the durable registry has been loaded.
// YAML decoding cannot resolve service IDs: services may exist only in SQLite.
func (c *Config) ValidateServiceReferences(services []ServiceConfig) error {
	known := make(map[string]bool, len(services))
	for _, service := range services {
		known[service.ID] = true
	}
	var problems []error
	for _, id := range c.Audit.ExcludedEventServices {
		if id != "" && !known[id] {
			problems = append(problems, fmt.Errorf("audit excluded_event_services names unknown service %q", id))
		}
	}
	if c.RequestAttestation != nil {
		for _, signer := range c.RequestAttestation.Signers {
			if signer.AllowRelay && (!known[signer.ID] || signer.ID == domain.AuthorityServiceID) {
				problems = append(problems, fmt.Errorf("request signer %q allow_relay requires a registered service with the same id", signer.ID))
			}
		}
	}
	return errors.Join(problems...)
}

func (c *Config) FingerprintKey() []byte {
	key, _ := base64.RawURLEncoding.DecodeString(c.Identity.SessionFingerprintKey.Value())
	return key
}

func (c *Config) TokenMaxAge() time.Duration {
	return c.Identity.TokenMaxAge.Std()
}

func (c *Config) FutureClockSkew() time.Duration {
	return c.Identity.FutureClockSkew.Std()
}

func (c *Config) AttestationFutureClockSkew() time.Duration {
	if c.RequestAttestation == nil {
		return 0
	}
	return c.RequestAttestation.FutureClockSkew.Std()
}

// wholeSecondsWithin reports whether value is a whole number of seconds in
// [minimum, maximum].
func wholeSecondsWithin(value duration.Duration, minimum, maximum time.Duration) bool {
	_, whole := value.WholeSeconds()
	return whole && value.Std() >= minimum && value.Std() <= maximum
}

func (c *Config) ReplayFingerprintKey() []byte {
	if c.RequestAttestation == nil {
		return nil
	}
	key, _ := base64.RawURLEncoding.DecodeString(c.RequestAttestation.ReplayFingerprintKey.Value())
	return key
}

func validID(value string) bool {
	if value == "" || len(value) > 64 || value != strings.ToLower(value) {
		return false
	}
	for _, char := range value {
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' && char != '_' {
			return false
		}
	}
	return true
}

// ValidateAgentReferences resolves references against database-owned registrations.
func (c *Config) ValidateAgentReferences(agents []AgentConfig) error {
	known := map[string]bool{}
	var problems []error
	for _, agent := range agents {
		known[agent.ID] = true
		for _, issuer := range c.PrincipalIssuers {
			if issuer.AgentIDPrefix != "" && strings.HasPrefix(agent.ID, issuer.AgentIDPrefix) {
				problems = append(problems, fmt.Errorf("agent %q uses principal issuer %q agent_id_prefix", agent.ID, issuer.ID))
			}
		}
	}
	if c.RequestAttestation != nil {
		for _, signer := range c.RequestAttestation.Signers {
			for _, id := range signer.AllowedAgents {
				if !known[id] {
					problems = append(problems, fmt.Errorf("request signer %q references unknown agent %q", signer.ID, id))
				}
			}
		}
	}
	return errors.Join(problems...)
}
