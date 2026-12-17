package nebartvaresource_test

// Runs the shared resource conformance vectors (conformance/resource in the
// Nebartva repository) against this package. The vectors are read in place
// through a relative path, so they cannot drift from the copy the other
// language packages run. The authority is replaced by an in-process
// RoundTripper: this validates request construction and answer handling, not
// a deployed authority.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	nr "github.com/carlos-sarmiento/nebartva/go/nebartvaresource"
)

const vectorSuite = "nebartva.resource-conformance.v1"

// Optional features of conformance/resource/README.md. This package
// implements every one, so no case is skipped.
var knownFeatures = map[string]bool{
	"body_digest_override":        true,
	"capability_override":         true,
	"coverage_detail":             true,
	"decision_policy":             true,
	"discovery_options":           true,
	"grant_status":                true,
	"request_channel":             true,
	"session_id":                  true,
	"default_capability":          true,
	"explicit_attestation":        true,
	"other_credentials":           true,
	"renderers":                   true,
	"trust_roots":                 true,
	"authority_transport":         true,
	"ca_file":                     true,
	"grant_table_policy":          true,
	"principal_on_denial":         true,
	"revocation":                  true,
	"strict_json":                 true,
	"token_charset":               true,
	"token_files":                 true,
	"validation_response_builder": true,
}

var supportedFeatures = knownFeatures

var tally struct {
	sync.Mutex
	run, skipped int
}

func TestMain(m *testing.M) {
	code := m.Run()
	if tally.run > 0 {
		fmt.Fprintf(os.Stderr, "resource conformance: %d vectors run, %d skipped\n", tally.run, tally.skipped)
	}
	os.Exit(code)
}

func vectorsDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join("..", "..", "conformance", "resource")
	if _, err := os.Stat(filepath.Join(dir, "README.md")); err != nil {
		wd, _ := os.Getwd()
		if strings.Contains(filepath.ToSlash(wd), "/pkg/mod/") {
			t.Skip("conformance vectors live in the Nebartva repository, not the module zip")
		}
		t.Fatalf("conformance vectors not found at %s: %v", dir, err)
	}
	return dir
}

type vectorFile struct {
	Suite    string                     `json:"suite"`
	Kind     string                     `json:"kind"`
	Defaults map[string]json.RawMessage `json:"defaults"`
	Cases    []vectorCase               `json:"cases"`
}

type vectorCase struct {
	Name     string          `json:"name"`
	Requires []string        `json:"requires"`
	Options  *vectorOptions  `json:"options"`
	Input    json.RawMessage `json:"input"`
	Expect   json.RawMessage `json:"expect"`
}

func loadVectors(t *testing.T, name string) vectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(vectorsDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if file.Suite != vectorSuite || len(file.Cases) == 0 {
		t.Fatalf("%s: suite %q with %d cases", name, file.Suite, len(file.Cases))
	}
	return file
}

// eachCase runs every supported case of a file as a subtest.
func eachCase(t *testing.T, name string, run func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase)) {
	t.Helper()
	file := loadVectors(t, name)
	for _, c := range file.Cases {
		supported := true
		for _, feature := range c.Requires {
			if !knownFeatures[feature] {
				t.Fatalf("%s/%s: unknown feature %q", name, c.Name, feature)
			}
			supported = supported && supportedFeatures[feature]
		}
		tally.Lock()
		if supported {
			tally.run++
		} else {
			tally.skipped++
		}
		tally.Unlock()
		t.Run(c.Name, func(t *testing.T) {
			if !supported {
				t.Skipf("requires %v", c.Requires)
			}
			run(t, file.Defaults, c)
		})
	}
}

// --- shared shapes ---

type vectorRequest struct {
	Method     string     `json:"method"`
	Target     string     `json:"target"`
	Path       string     `json:"path"`
	Headers    [][]string `json:"headers"`
	Body       *bodyValue `json:"body"`
	BodySHA256 string     `json:"body_sha256"`
	// MountPrefix is the prefix the application is mounted under, when the
	// vector exercises a mounted app.
	MountPrefix string `json:"mount_prefix"`
}

type bodyValue struct {
	UTF8      *string `json:"utf8"`
	Base64URL *string `json:"base64url"`
}

func (b *bodyValue) bytes(t *testing.T) []byte {
	if b == nil {
		return nil
	}
	if b.UTF8 != nil {
		return []byte(*b.UTF8)
	}
	data, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(*b.Base64URL, "="))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func headerOf(pairs [][]string) http.Header {
	header := http.Header{}
	for _, pair := range pairs {
		header.Add(pair[0], pair[1])
	}
	return header
}

// choice picks a per-case request override when the case carries one.
func choice(override *json.RawMessage, fallback json.RawMessage) json.RawMessage {
	if override != nil {
		return *override
	}
	return fallback
}

func (r vectorRequest) facts(t *testing.T) nr.RequestFacts {
	facts := nr.RequestFacts{Method: r.Method, Target: r.Target, Path: r.Path,
		Header: headerOf(r.Headers), BodySHA256: r.BodySHA256, MountPrefix: r.MountPrefix}
	if facts.Method == "" {
		facts.Method = http.MethodPost
	}
	if facts.Target == "" {
		facts.Target = facts.Path
	}
	if r.BodySHA256 == "" {
		facts.Body = r.Body.bytes(t)
	}
	return facts
}

type authorityResponse struct {
	Status     int             `json:"status"`
	Body       json.RawMessage `json:"body"`
	BodyText   *string         `json:"body_text"`
	PadToBytes int             `json:"pad_to_bytes"`
}

func padded(t *testing.T, body json.RawMessage, text *string, pad int) []byte {
	t.Helper()
	var data []byte
	if text != nil {
		data = []byte(*text)
	} else {
		var compact bytes.Buffer
		if err := json.Compact(&compact, body); err != nil {
			t.Fatal(err)
		}
		data = compact.Bytes()
	}
	if pad > 0 {
		if len(data) > pad {
			t.Fatalf("body of %d bytes exceeds pad_to_bytes %d", len(data), pad)
		}
		data = append(data, bytes.Repeat([]byte(" "), pad-len(data))...)
	}
	return data
}

type recorded struct {
	method string
	url    string
	header http.Header
	body   []byte
}

// fakeAuthority records outgoing requests and answers with one response; a
// nil response fails the transport.
type fakeAuthority struct {
	t        *testing.T
	response *authorityResponse
	sent     []recorded
}

func (f *fakeAuthority) RoundTrip(r *http.Request) (*http.Response, error) {
	var body []byte
	if r.Body != nil {
		body, _ = io.ReadAll(r.Body)
	}
	f.sent = append(f.sent, recorded{method: r.Method, url: r.URL.String(), header: r.Header.Clone(), body: body})
	if f.response == nil {
		return nil, errors.New("the authority must not be called")
	}
	header := http.Header{"Content-Type": {"application/json"}}
	if f.response.Status >= 300 && f.response.Status < 400 {
		header.Set("Location", "https://elsewhere.example/")
	}
	data := padded(f.t, f.response.Body, f.response.BodyText, f.response.PadToBytes)
	return &http.Response{StatusCode: f.response.Status, Header: header, Body: io.NopCloser(bytes.NewReader(data)), Request: r, ContentLength: int64(len(data))}, nil
}

var defaultConfig = map[string]any{
	"authority_url":    "https://nebartva.example",
	"service_id":       "example",
	"service_token":    "synthetic-service-token-000000000000000",
	"validation_token": "synthetic-validation-token-0000000000000",
	"timeout":          "5s",
}

func configFor(t *testing.T, overrides ...json.RawMessage) *nr.Config {
	t.Helper()
	merged := map[string]any{}
	for key, value := range defaultConfig {
		merged[key] = value
	}
	for _, raw := range overrides {
		if raw == nil {
			continue
		}
		var values map[string]any
		if err := json.Unmarshal(raw, &values); err != nil {
			t.Fatal(err)
		}
		for key, value := range values {
			merged[key] = value
		}
	}
	config, err := nr.LoadConfig(merged)
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func authorizer(t *testing.T, config *nr.Config, response *authorityResponse, now int64, extra ...nr.AuthorizerOption) (*nr.Authorizer, *fakeAuthority) {
	fake := &fakeAuthority{t: t, response: response}
	options := append([]nr.AuthorizerOption{nr.WithTransport(fake), nr.WithClock(func() time.Time { return time.Unix(now, 0) })}, extra...)
	return nr.NewAuthorizer(config, options...), fake
}

type vectorCapability struct {
	Type              string          `json:"type"`
	Payload           json.RawMessage `json:"payload"`
	AllowTargetSubset bool            `json:"allow_target_subset"`
	AllowFieldSubset  bool            `json:"allow_field_subset"`
}

func (c *vectorCapability) capability() nr.Capability {
	return nr.Capability{Type: c.Type, Payload: c.Payload, AllowTargetSubset: c.AllowTargetSubset, AllowFieldSubset: c.AllowFieldSubset}
}

// usageError reports whether err is a usage error: a plain error, never an
// [*nr.Error], returned before the authority is called.
func usageError(err error) bool {
	_, isResourceError := nr.AsError(err)
	return err != nil && !isResourceError
}

type vectorOptions struct {
	Capability             *vectorCapability `json:"capability"`
	Attestation            *string           `json:"attestation"`
	RejectOtherCredentials bool              `json:"reject_other_credentials"`
	DiscoveryOptions       *struct {
		Paths          []string `json:"paths"`
		ExtraMethods   []string `json:"extra_methods"`
		GetIsDiscovery bool     `json:"get_is_discovery"`
	} `json:"discovery_options"`
	IncludeRequestChannel bool   `json:"include_request_channel"`
	ResponseDetail        string `json:"response_detail"`
	IncludeSessionID      bool   `json:"include_session_id"`
	IncludeOnDenial       bool   `json:"include_principal_on_denial"`
	Policy                *struct {
		RequireSessionScope    bool  `json:"require_session_scope"`
		MaxRemainingTTLSeconds int64 `json:"max_remaining_ttl_seconds"`
		RefuseStanding         bool  `json:"refuse_standing"`
	} `json:"policy"`
	ExtraMethods []string `json:"extra_methods"`
	Paths        []string `json:"paths"`
}

func (o *vectorOptions) verifyOptions(t *testing.T) []nr.Option {
	if o == nil {
		return nil
	}
	var options []nr.Option
	if o.Capability != nil {
		options = append(options, nr.WithCapability(o.Capability.capability()))
	}
	if o.Attestation != nil {
		options = append(options, nr.WithAttestation(*o.Attestation))
	}
	if o.RejectOtherCredentials {
		options = append(options, nr.WithRejectOtherCredentials())
	}
	if d := o.DiscoveryOptions; d != nil {
		options = append(options, nr.WithDiscoveryOptions(nr.DiscoveryOptions{Paths: d.Paths, ExtraMethods: d.ExtraMethods, GetIsDiscovery: d.GetIsDiscovery}))
	}
	if o.IncludeRequestChannel {
		options = append(options, nr.WithRequestChannel())
	}
	if o.IncludeSessionID {
		options = append(options, nr.WithSessionID())
	}
	if o.IncludeOnDenial {
		options = append(options, nr.WithPrincipalOnDenial())
	}
	switch o.ResponseDetail {
	case "":
	case "coverage":
		options = append(options, nr.WithCoverage())
	default:
		t.Fatalf("unknown response_detail %q", o.ResponseDetail)
	}
	if o.Policy != nil {
		options = append(options, nr.WithPolicy(nr.DecisionPolicy{
			RequireSessionScope: o.Policy.RequireSessionScope,
			MaxRemainingTTL:     time.Duration(o.Policy.MaxRemainingTTLSeconds) * time.Second,
			RefuseStanding:      o.Policy.RefuseStanding,
		}))
	}
	return options
}

type expectedError struct {
	Status    int             `json:"status"`
	Category  string          `json:"category"`
	Principal json.RawMessage `json:"principal"`
	// Reason and Body are compared only when the vector names them; a null
	// reason means none.
	Reason *json.RawMessage `json:"reason"`
	Body   json.RawMessage  `json:"body"`
}

func (e *expectedError) UnmarshalJSON(data []byte) error {
	type plain expectedError
	var value plain
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(data, &members); err != nil {
		return err
	}
	if reason, ok := members["reason"]; ok {
		value.Reason = &reason
	}
	*e = expectedError(value)
	return nil
}

func assertError(t *testing.T, err error, expected *expectedError) {
	t.Helper()
	resourceError, ok := nr.AsError(err)
	if !ok {
		t.Fatalf("got %v, want %s/%d", err, expected.Category, expected.Status)
	}
	// A vector omits status where no HTTP response applies.
	if resourceError.Category != expected.Category || (expected.Status != 0 && resourceError.Status != expected.Status) {
		t.Fatalf("got %s/%d, want %s/%d", resourceError.Category, resourceError.Status, expected.Category, expected.Status)
	}
	if expected.Reason != nil {
		var want *string
		_ = json.Unmarshal(*expected.Reason, &want)
		got := resourceError.Reason
		if (want == nil && got != "") || (want != nil && *want != got) {
			t.Fatalf("reason %q, want %s", got, *expected.Reason)
		}
	}
	if expected.Body != nil {
		jsonEqual(t, nr.ErrorBody(resourceError), expected.Body)
	}
}

func jsonEqual(t *testing.T, got, want any) {
	t.Helper()
	normalize := func(value any) any {
		var data []byte
		switch v := value.(type) {
		case []byte:
			data = v
		case json.RawMessage:
			data = v
		default:
			var err error
			if data, err = json.Marshal(v); err != nil {
				t.Fatal(err)
			}
		}
		var decoded any
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("invalid JSON %q: %v", data, err)
		}
		return decoded
	}
	if g, w := normalize(got), normalize(want); !reflect.DeepEqual(g, w) {
		gotText, _ := json.Marshal(g)
		wantText, _ := json.Marshal(w)
		t.Fatalf("JSON mismatch\n got: %s\nwant: %s", gotText, wantText)
	}
}

func unmarshal(t *testing.T, data json.RawMessage, target any) {
	t.Helper()
	if data == nil {
		return
	}
	if err := json.Unmarshal(data, target); err != nil {
		t.Fatal(err)
	}
}

func allowFor(t *testing.T, facts nr.RequestFacts) *authorityResponse {
	principal := `{"agent_id":"agent-a","runtime_id":"agent-runtime","session_fingerprint":"synthetic-session-fingerprint"}`
	body := `{"version":"nebartva.request-authorization.v1","allowed":true,"grant_id":"synthetic-grant","scope":"agent","expires_at":null,"retry":false,"principal":` + principal + `}`
	if facts.BodySHA256 == "" && nr.IsDiscovery(facts.Method, facts.RoutingPath(), facts.Body, nr.DiscoveryOptions{}) {
		body = `{"version":"nebartva.request-authentication.v1","authenticated":true,"agent_id":"agent-a","expires_at":1788100030,"retry":false,"principal":` + principal + `}`
	}
	return &authorityResponse{Status: 200, Body: json.RawMessage(body)}
}

// --- runners, one per vector kind ---

func TestObservedRequest(t *testing.T) {
	eachCase(t, "observed-request.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var request vectorRequest
		unmarshal(t, c.Input, &request)
		var expect struct {
			Attestation string          `json:"attestation"`
			Observed    json.RawMessage `json:"observed"`
			Error       *expectedError  `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		facts := request.facts(t)
		var response *authorityResponse
		if expect.Error == nil {
			response = allowFor(t, facts)
		}
		a, fake := authorizer(t, configFor(t), response, 1788100000)
		options := c.Options.verifyOptions(t)
		_, err := a.Verify(context.Background(), facts, options...)
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			if len(fake.sent) != 0 {
				t.Fatal("the authority was called")
			}
			// Observe agrees with the full path.
			_, _, observeErr := nr.Observe(facts, options...)
			assertError(t, observeErr, expect.Error)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if len(fake.sent) != 1 {
			t.Fatalf("%d authority calls", len(fake.sent))
		}
		var sent struct {
			Attestation string          `json:"request_attestation"`
			Observed    json.RawMessage `json:"observed_request"`
		}
		unmarshal(t, fake.sent[0].body, &sent)
		if sent.Attestation != expect.Attestation {
			t.Fatalf("attestation %q, want %q", sent.Attestation, expect.Attestation)
		}
		jsonEqual(t, sent.Observed, expect.Observed)
		attestation, observed, err := nr.Observe(facts, options...)
		if err != nil || attestation != expect.Attestation {
			t.Fatalf("Observe: %q %v", attestation, err)
		}
		jsonEqual(t, observed, expect.Observed)
	})
}

func TestDiscovery(t *testing.T) {
	eachCase(t, "discovery.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Method      string         `json:"method"`
			Path        string         `json:"path"`
			MountPrefix string         `json:"mount_prefix"`
			Body        *bodyValue     `json:"body"`
			Options     *vectorOptions `json:"options"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Discovery bool `json:"discovery"`
		}
		unmarshal(t, c.Expect, &expect)
		var options nr.DiscoveryOptions
		if input.Options != nil {
			options = nr.DiscoveryOptions{Paths: input.Options.Paths, ExtraMethods: input.Options.ExtraMethods}
		}
		path := nr.RoutingPath(input.Path, input.MountPrefix)
		if got := nr.IsDiscovery(input.Method, path, input.Body.bytes(t), options); got != expect.Discovery {
			t.Fatalf("discovery %v, want %v", got, expect.Discovery)
		}
	})
}

func TestAuthorityRequest(t *testing.T) {
	eachCase(t, "authority-request.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Request    vectorRequest      `json:"request"`
			Config     json.RawMessage    `json:"config"`
			Options    *vectorOptions     `json:"options"`
			Response   *authorityResponse `json:"authority_response"`
			Authorizer struct {
				DefaultCapability *vectorCapability `json:"default_capability"`
			} `json:"authorizer"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			UsageError bool `json:"usage_error"`
			Request    struct {
				Method  string            `json:"method"`
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
				Body    json.RawMessage   `json:"body"`
			} `json:"authority_request"`
			Result struct {
				AgentID string `json:"agent_id"`
			} `json:"result"`
		}
		unmarshal(t, c.Expect, &expect)
		var now int64
		unmarshal(t, defaults["now"], &now)
		var extra []nr.AuthorizerOption
		if input.Authorizer.DefaultCapability != nil {
			extra = append(extra, nr.WithDefaultCapability(input.Authorizer.DefaultCapability.capability()))
		}
		a, fake := authorizer(t, configFor(t, defaults["config"], input.Config), input.Response, now, extra...)
		verified, err := a.Verify(context.Background(), input.Request.facts(t), input.Options.verifyOptions(t)...)
		if expect.UsageError {
			if !usageError(err) || len(fake.sent) != 0 {
				t.Fatalf("want a usage error before any call, got %v after %d calls", err, len(fake.sent))
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		if verified.AgentID() != expect.Result.AgentID {
			t.Fatalf("agent %q", verified.AgentID())
		}
		if len(fake.sent) != 1 {
			t.Fatalf("%d authority calls", len(fake.sent))
		}
		sent := fake.sent[0]
		if sent.method != expect.Request.Method || sent.url != expect.Request.URL {
			t.Fatalf("sent %s %s, want %s %s", sent.method, sent.url, expect.Request.Method, expect.Request.URL)
		}
		for name, value := range expect.Request.Headers {
			if got := sent.header.Values(name); len(got) != 1 || got[0] != value {
				t.Fatalf("header %s = %q, want %q", name, got, value)
			}
		}
		jsonEqual(t, sent.body, expect.Request.Body)
	})
}

type expectedAllow struct {
	AgentID        string          `json:"agent_id"`
	Principal      json.RawMessage `json:"principal"`
	GrantID        string          `json:"grant_id"`
	Scope          string          `json:"scope"`
	ExpiresAt      *int64          `json:"expires_at"`
	RequestChannel string          `json:"request_channel"`
	Coverage       *struct {
		CoveredBy  string `json:"covered_by"`
		Standing   bool   `json:"standing"`
		Overridden bool   `json:"overridden"`
	} `json:"coverage"`
}

// callEntry runs the vector's entry point: Verify, or the direct Authorize
// or Authenticate, wrapped as a Verified.
func callEntry(a *nr.Authorizer, call string, facts nr.RequestFacts, options []nr.Option) (*nr.Verified, error) {
	ctx := context.Background()
	switch call {
	case "authorize":
		authorization, err := a.Authorize(ctx, facts, options...)
		if err != nil {
			return nil, err
		}
		return &nr.Verified{Kind: nr.KindAuthorization, Principal: authorization.Principal, Authorization: authorization}, nil
	case "authenticate":
		authentication, err := a.Authenticate(ctx, facts, options...)
		if err != nil {
			return nil, err
		}
		return &nr.Verified{Kind: nr.KindAuthentication, Principal: authentication.Principal, Authentication: authentication}, nil
	}
	return a.Verify(ctx, facts, options...)
}

func runDecisions(t *testing.T, name, endpoint string) {
	eachCase(t, name, func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Response *authorityResponse `json:"authority_response"`
			Options  *vectorOptions     `json:"options"`
			Call     string             `json:"call"`
			Request  *json.RawMessage   `json:"request"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Allow         *expectedAllow `json:"allow"`
			Authenticated *expectedAllow `json:"authenticated"`
			Error         *expectedError `json:"error"`
			UsageError    bool           `json:"usage_error"`
		}
		unmarshal(t, c.Expect, &expect)
		var request vectorRequest
		unmarshal(t, choice(input.Request, defaults["request"]), &request)
		var now int64
		unmarshal(t, defaults["now"], &now)
		a, fake := authorizer(t, configFor(t), input.Response, now)
		verified, err := callEntry(a, input.Call, request.facts(t), input.Options.verifyOptions(t))
		if expect.UsageError {
			if !usageError(err) || len(fake.sent) != 0 {
				t.Fatalf("want a usage error before any call, got %v after %d calls", err, len(fake.sent))
			}
			return
		}
		if len(fake.sent) != 1 || !strings.HasSuffix(fake.sent[0].url, endpoint) {
			t.Fatalf("authority calls %d to %v", len(fake.sent), fake.sent)
		}
		switch {
		case expect.Error != nil:
			if verified != nil {
				t.Fatalf("unexpected success for %s", verified.AgentID())
			}
			assertError(t, err, expect.Error)
			resourceError, _ := nr.AsError(err)
			if expect.Error.Principal == nil {
				if resourceError.Principal != nil {
					t.Fatalf("unexpected denial principal %+v", resourceError.Principal)
				}
			} else {
				if resourceError.Principal == nil {
					t.Fatal("the denial principal is missing")
				}
				jsonEqual(t, resourceError.Principal, expect.Error.Principal)
			}
		case expect.Allow != nil:
			if err != nil {
				t.Fatal(err)
			}
			got := verified.Authorization
			if verified.Kind != nr.KindAuthorization || got == nil || verified.AgentID() != expect.Allow.AgentID {
				t.Fatalf("verified %+v", verified)
			}
			jsonEqual(t, got.Principal, expect.Allow.Principal)
			var expires *int64
			if got.ExpiresAt != nil {
				value := got.ExpiresAt.Unix()
				expires = &value
			}
			if got.GrantID != expect.Allow.GrantID || got.Scope != expect.Allow.Scope || !reflect.DeepEqual(expires, expect.Allow.ExpiresAt) || got.RequestChannel != expect.Allow.RequestChannel {
				t.Fatalf("allow %+v (expires %v), want %+v", got, expires, expect.Allow)
			}
			switch want := expect.Allow.Coverage; {
			case want == nil && got.Coverage != nil:
				t.Fatalf("unexpected coverage %+v", got.Coverage)
			case want != nil && (got.Coverage == nil || got.Coverage.CoveredBy != want.CoveredBy || got.Coverage.Standing != want.Standing || got.Coverage.Overridden != want.Overridden):
				t.Fatalf("coverage %+v, want %+v", got.Coverage, want)
			}
		case expect.Authenticated != nil:
			if err != nil {
				t.Fatal(err)
			}
			if verified.Kind != nr.KindAuthentication || verified.Authentication == nil || verified.AgentID() != expect.Authenticated.AgentID {
				t.Fatalf("verified %+v", verified)
			}
			jsonEqual(t, verified.Authentication.Principal, expect.Authenticated.Principal)
		default:
			t.Fatal("vector has no expectation")
		}
	})
}

func TestAuthorizationDecision(t *testing.T) {
	runDecisions(t, "authorization-decision.json", "/v1/request-authorize")
}

func TestAuthenticationDecision(t *testing.T) {
	runDecisions(t, "authentication-decision.json", "/v1/request-authenticate")
}

func TestPrincipal(t *testing.T) {
	eachCase(t, "principal.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input map[string]json.RawMessage
		unmarshal(t, c.Input, &input)
		var expect struct {
			Principal json.RawMessage `json:"principal"`
			Error     *expectedError  `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		parse := nr.ParsePrincipal
		if string(input["include_session_id"]) == "true" {
			parse = nr.ParsePrincipalWithSessionID
		}
		principal, err := parse(input["principal"])
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		jsonEqual(t, principal, expect.Principal)
	})
}

func TestCallbackAuth(t *testing.T) {
	eachCase(t, "callback-auth.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Headers [][]string `json:"headers"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Authorized bool           `json:"authorized"`
			Error      *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		err := nr.CheckCallback(configFor(t, defaults["config"]), headerOf(input.Headers))
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil || !expect.Authorized {
			t.Fatalf("authorized=%v err=%v", expect.Authorized, err)
		}
	})
}

func postCallback(t *testing.T, handler http.Handler, headers [][]string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	return callCallback(t, handler, http.MethodPost, headers, body)
}

func callCallback(t *testing.T, handler http.Handler, method string, headers [][]string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	if method == "" {
		method = http.MethodPost
	}
	request := httptest.NewRequest(method, "/.well-known/nebartva/callback", bytes.NewReader(body))
	request.Header = headerOf(headers)
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// callbackInput is a validate.json or revocation.json request.
type callbackInput struct {
	Method     string          `json:"method"`
	Headers    [][]string      `json:"headers"`
	Body       json.RawMessage `json:"body"`
	BodyText   *string         `json:"body_text"`
	PadToBytes int             `json:"pad_to_bytes"`
	Hook       string          `json:"hook"`
	Policy     string          `json:"policy"`
}

func (c callbackInput) call(t *testing.T, handler http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	var body []byte
	if c.Body != nil || c.BodyText != nil {
		body = padded(t, c.Body, c.BodyText, c.PadToBytes)
	}
	return callCallback(t, handler, c.Method, c.Headers, body)
}

// assertErrorResponse checks a handler's error status and its body's error
// member.
func assertErrorResponse(t *testing.T, recorder *httptest.ResponseRecorder, expected *expectedError) {
	t.Helper()
	if recorder.Code != expected.Status {
		t.Fatalf("status %d, want %d: %s", recorder.Code, expected.Status, recorder.Body)
	}
	jsonEqual(t, recorder.Body.Bytes(), map[string]string{"error": expected.Category})
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control %q", recorder.Header().Get("Cache-Control"))
	}
	if expected.Status == http.StatusMethodNotAllowed && recorder.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("Allow %q", recorder.Header().Get("Allow"))
	}
}

// TestValidate runs the standard standing validator through its handler:
// order, limits, and rejection codes.
func TestValidate(t *testing.T) {
	eachCase(t, "validate.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input callbackInput
		unmarshal(t, c.Input, &input)
		var expect struct {
			Response json.RawMessage `json:"response"`
			Error    *expectedError  `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		var summary string
		unmarshal(t, defaults["summary"], &summary)
		config := configFor(t, defaults["config"])
		policy, err := nr.StandingAccessPolicy(config.ServiceID, "", summary)
		if err != nil {
			t.Fatal(err)
		}
		switch input.Policy {
		case "":
		case "fail":
			policy = func(context.Context, nr.ValidationRequest) (nr.ValidationResult, error) {
				return nr.ValidationResult{}, errors.New("live state unavailable")
			}
		default:
			t.Fatalf("unknown policy %q", input.Policy)
		}
		recorder := input.call(t, nr.ValidationHandler(config, policy))
		if expect.Error != nil {
			assertErrorResponse(t, recorder, expect.Error)
			return
		}
		if recorder.Code != http.StatusOK || recorder.Header().Get("Content-Type") != "application/json" {
			t.Fatalf("status %d content type %q", recorder.Code, recorder.Header().Get("Content-Type"))
		}
		jsonEqual(t, recorder.Body.Bytes(), expect.Response)
	})
}

type vectorAccept struct {
	CanonicalType    string          `json:"canonical_type"`
	CanonicalPayload json.RawMessage `json:"canonical_payload"`
	Display          nr.Display      `json:"display"`
	ApprovalOptions  []struct {
		Label      string `json:"label"`
		Scope      string `json:"scope"`
		Standing   bool   `json:"standing"`
		TTLSeconds *int64 `json:"ttl_seconds"`
	} `json:"approval_options"`
	AdditionalData json.RawMessage `json:"additional_data"`
}

type vectorRow struct {
	Payload         json.RawMessage `json:"payload"`
	Canonicalize    json.RawMessage `json:"canonicalize"`
	Title           string          `json:"title"`
	Summary         string          `json:"summary"`
	Scopes          *[]string       `json:"scopes"`
	Standing        bool            `json:"standing"`
	MaxTTLSeconds   int64           `json:"max_ttl_seconds"`
	MinTTLSeconds   int64           `json:"min_ttl_seconds"`
	CanonicalType   string          `json:"canonical_type"`
	AdditionalData  json.RawMessage `json:"additional_data"`
	ApprovalOptions []struct {
		Label string `json:"label"`
		nr.GrantOption
	} `json:"approval_options"`
}

func (r vectorRow) policy(t *testing.T) nr.GrantPolicy {
	row := nr.GrantPolicy{Title: r.Title, Summary: r.Summary, MaxTTLSeconds: r.MaxTTLSeconds, MinTTLSeconds: r.MinTTLSeconds, CanonicalType: r.CanonicalType}
	if r.Payload != nil {
		row.Payload = r.Payload
	}
	if r.Scopes != nil {
		row.Scopes = append([]string{}, (*r.Scopes)...)
	}
	if r.Standing {
		row.Standing = nr.StandingAllowed
	}
	if r.AdditionalData != nil {
		data := r.AdditionalData
		row.AdditionalData = func(nr.ValidationRequest, any) any { return data }
	}
	for _, option := range r.ApprovalOptions {
		row.ApprovalOptions = append(row.ApprovalOptions, nr.ApprovalOption{Label: option.Label, GrantOption: option.GrantOption})
	}
	if r.Canonicalize != nil {
		var marker any
		unmarshal(t, r.Canonicalize, &marker)
		row.Canonicalize = func(_ context.Context, request nr.ValidationRequest) (any, *nr.Rejection, error) {
			switch m := marker.(type) {
			case string:
				switch m {
				case "none":
					return nil, nil, nil
				case "agent":
					return map[string]string{"agent": request.AgentID}, nil, nil
				case "fail":
					return nil, nil, errors.New("synthetic live-state failure")
				}
			case map[string]any:
				code, _ := m["reject"].(string)
				maximum, _ := m["max_ttl_seconds"].(float64)
				return nil, &nr.Rejection{Code: code, MaxTTLSeconds: int64(maximum)}, nil
			}
			t.Fatalf("unknown canonicalizer %v", marker)
			return nil, nil, nil
		}
	}
	return row
}

func TestGrantTable(t *testing.T) {
	eachCase(t, "grant-table.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Table          map[string]vectorRow `json:"table"`
			StandingAccess *struct {
				ServiceID string  `json:"service_id"`
				Summary   string  `json:"summary"`
				Title     *string `json:"title"`
			} `json:"standing_access"`
			Request struct {
				Type      string          `json:"type"`
				Payload   json.RawMessage `json:"payload"`
				Requested nr.GrantOption  `json:"requested"`
			} `json:"request"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Response          json.RawMessage `json:"response"`
			ConstructionError bool            `json:"construction_error"`
			PolicyFailure     bool            `json:"policy_failure"`
		}
		unmarshal(t, c.Expect, &expect)
		var policy nr.ValidationPolicy
		var err error
		if sa := input.StandingAccess; sa != nil {
			title := ""
			if sa.Title != nil {
				title = *sa.Title
			}
			policy, err = nr.StandingAccessPolicy(sa.ServiceID, title, sa.Summary)
		} else {
			if input.Table == nil {
				unmarshal(t, defaults["table"], &input.Table)
			}
			table := map[string]nr.GrantPolicy{}
			for grantType, row := range input.Table {
				table[grantType] = row.policy(t)
			}
			policy, err = nr.GrantTablePolicy(table)
		}
		if expect.ConstructionError {
			if err == nil {
				t.Fatal("the table was accepted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		request := nr.ValidationRequest{AgentID: "agent-a", SessionFingerprint: "f", Type: input.Request.Type, Payload: input.Request.Payload, Requested: input.Request.Requested}
		result, err := policy(context.Background(), request)
		if expect.PolicyFailure {
			if err == nil {
				t.Fatal("the policy did not fail")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		answer, err := nr.BuildValidationResponse(request.Requested, result)
		if err != nil {
			t.Fatal(err)
		}
		jsonEqual(t, answer, expect.Response)
	})
}

func TestRender(t *testing.T) {
	eachCase(t, "render.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Request  *vectorRequest     `json:"request"`
			Response *authorityResponse `json:"authority_response"`
			Options  *vectorOptions     `json:"options"`
			Renderer struct {
				Kind       string `json:"kind"`
				Code       int    `json:"code"`
				HTTPStatus int    `json:"http_status"`
			} `json:"renderer"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Status  int               `json:"status"`
			Headers map[string]string `json:"headers"`
			Body    json.RawMessage   `json:"body"`
		}
		unmarshal(t, c.Expect, &expect)
		request := input.Request
		if request == nil {
			request = &vectorRequest{}
			unmarshal(t, defaults["request"], request)
		}
		var now int64
		unmarshal(t, defaults["now"], &now)
		a, _ := authorizer(t, configFor(t), input.Response, now)
		facts := request.facts(t)
		_, err := a.Verify(context.Background(), facts, input.Options.verifyOptions(t)...)
		if err == nil {
			t.Fatal("the request was not refused")
		}
		render := nr.Renderer(func(w http.ResponseWriter, _ *http.Request, _ *nr.RPCCall, err error) { nr.WriteError(w, err) })
		if input.Renderer.Kind == "jsonrpc" {
			render = nr.NewJSONRPCRenderer(nr.JSONRPCRendererOptions{Code: input.Renderer.Code, HTTPStatus: input.Renderer.HTTPStatus})
		}
		recorder := httptest.NewRecorder()
		render(recorder, nil, nr.ParseRPCCall(facts.Body), err)
		if recorder.Code != expect.Status {
			t.Fatalf("status %d, want %d", recorder.Code, expect.Status)
		}
		for name, value := range expect.Headers {
			if got := recorder.Header().Get(name); got != value {
				t.Fatalf("%s %q, want %q", name, got, value)
			}
		}
		jsonEqual(t, recorder.Body.Bytes(), expect.Body)
	})
}

func TestValidationResponse(t *testing.T) {
	eachCase(t, "validation-response.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Requested nr.GrantOption `json:"requested"`
			Result    struct {
				Accept *vectorAccept `json:"accept"`
				Reject *struct {
					Code          string `json:"code"`
					MaxTTLSeconds int64  `json:"max_ttl_seconds"`
				} `json:"reject"`
			} `json:"result"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Response json.RawMessage `json:"response"`
			Error    *expectedError  `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		var result nr.ValidationResult
		if accept := input.Result.Accept; accept != nil {
			acceptance := nr.Acceptance{CanonicalType: accept.CanonicalType, CanonicalPayload: accept.CanonicalPayload, Display: accept.Display}
			if accept.AdditionalData != nil {
				acceptance.AdditionalData = accept.AdditionalData
			}
			for _, option := range accept.ApprovalOptions {
				acceptance.ApprovalOptions = append(acceptance.ApprovalOptions, nr.ApprovalOption{Label: option.Label, GrantOption: nr.GrantOption{Scope: option.Scope, Standing: option.Standing, TTLSeconds: option.TTLSeconds}})
			}
			result = nr.Accept(acceptance)
		}
		if reject := input.Result.Reject; reject != nil {
			result = nr.ValidationResult{Reject: &nr.Rejection{Code: reject.Code, MaxTTLSeconds: reject.MaxTTLSeconds}}
		}
		answer, err := nr.BuildValidationResponse(input.Requested, result)
		if expect.Error != nil {
			// The builder's failures answer 500.
			assertError(t, err, &expectedError{Status: http.StatusInternalServerError, Category: expect.Error.Category})
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		jsonEqual(t, answer, expect.Response)
	})
}

func TestRevocation(t *testing.T) {
	eachCase(t, "revocation.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input callbackInput
		unmarshal(t, c.Input, &input)
		var expect struct {
			Status int `json:"status"`
			Notice *struct {
				GrantID   string `json:"grant_id"`
				RevokedAt *struct {
					Unix int64 `json:"unix"`
				} `json:"revoked_at"`
				Reason *string `json:"reason"`
			} `json:"notice"`
			Error *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		var notices []nr.RevocationNotice
		handler := nr.RevocationHandler(configFor(t, defaults["config"]), func(_ context.Context, notice nr.RevocationNotice) error {
			notices = append(notices, notice)
			switch input.Hook {
			case "":
				return nil
			case "fail":
				return errors.New("grant store unavailable")
			}
			t.Fatalf("unknown hook %q", input.Hook)
			return nil
		})
		recorder := input.call(t, handler)
		if expect.Error != nil {
			assertErrorResponse(t, recorder, expect.Error)
			if input.Hook == "" && len(notices) != 0 {
				t.Fatal("the hook ran for a refused notice")
			}
			return
		}
		if recorder.Code != expect.Status || len(notices) != 1 {
			t.Fatalf("status %d with %d notices", recorder.Code, len(notices))
		}
		got := notices[0]
		if got.GrantID != expect.Notice.GrantID || !reflect.DeepEqual(got.Reason, expect.Notice.Reason) {
			t.Fatalf("notice %+v", got)
		}
		switch {
		case expect.Notice.RevokedAt == nil && got.RevokedAt != nil:
			t.Fatalf("revoked_at %v, want null", got.RevokedAt)
		case expect.Notice.RevokedAt != nil && (got.RevokedAt == nil || got.RevokedAt.Unix() != expect.Notice.RevokedAt.Unix):
			t.Fatalf("revoked_at %v, want %d", got.RevokedAt, expect.Notice.RevokedAt.Unix)
		}
	})
}

func TestGrantStatus(t *testing.T) {
	eachCase(t, "grant-status.json", func(t *testing.T, defaults map[string]json.RawMessage, c vectorCase) {
		var input struct {
			GrantID  string             `json:"grant_id"`
			Response *authorityResponse `json:"authority_response"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Request *struct {
				Method  string            `json:"method"`
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			} `json:"authority_request"`
			Status *struct {
				GrantID   string `json:"grant_id"`
				Active    bool   `json:"active"`
				ExpiresAt *int64 `json:"expires_at"`
				RevokedAt *int64 `json:"revoked_at"`
			} `json:"status"`
			Error *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		var now int64
		unmarshal(t, defaults["now"], &now)
		a, fake := authorizer(t, configFor(t, defaults["config"]), input.Response, now)
		status, err := a.GrantStatus(context.Background(), input.GrantID)
		if len(fake.sent) != 1 {
			t.Fatalf("%d authority calls", len(fake.sent))
		}
		if expect.Request != nil {
			sent := fake.sent[0]
			if sent.method != expect.Request.Method || sent.url != expect.Request.URL {
				t.Fatalf("sent %s %s, want %s %s", sent.method, sent.url, expect.Request.Method, expect.Request.URL)
			}
			for name, value := range expect.Request.Headers {
				if got := sent.header.Values(name); len(got) != 1 || got[0] != value {
					t.Fatalf("header %s = %q, want %q", name, got, value)
				}
			}
		}
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		unix := func(stamp *time.Time) *int64 {
			if stamp == nil {
				return nil
			}
			value := stamp.Unix()
			return &value
		}
		if status.GrantID != expect.Status.GrantID || status.Active != expect.Status.Active || !reflect.DeepEqual(unix(status.ExpiresAt), expect.Status.ExpiresAt) || !reflect.DeepEqual(unix(status.RevokedAt), expect.Status.RevokedAt) {
			t.Fatalf("status %+v, want %+v", status, expect.Status)
		}
	})
}

func fileReader(files map[string]string) nr.TokenFileReader {
	return func(path string) ([]byte, error) {
		content, ok := files[path]
		if !ok {
			return nil, os.ErrNotExist
		}
		if content == "" {
			return nil, errors.New("token file must be a regular, non-empty file")
		}
		return []byte(content), nil
	}
}

func TestConfig(t *testing.T) {
	eachCase(t, "config.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Nebartva map[string]any    `json:"nebartva"`
			Files    map[string]string `json:"files"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Config json.RawMessage `json:"config"`
			Error  *expectedError  `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		config, err := nr.LoadConfig(input.Nebartva, nr.WithTokenFileReader(fileReader(input.Files)), nr.WithCAFileReader(fileReader(input.Files)))
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]any{
			"authority_url":    config.AuthorityURL,
			"service_id":       config.ServiceID,
			"service_token":    config.ServiceToken.Value(),
			"validation_token": config.ValidationToken.Value(),
			"timeout_ms":       config.Timeout.Milliseconds(),
		}
		if config.CAFile != "" {
			got["ca_file"] = config.CAFile
			// The bundle loads into the authority transport.
			if nr.NewAuthorizer(config) == nil {
				t.Fatal("no authorizer")
			}
		}
		jsonEqual(t, got, expect.Config)
	})
}

func TestDuration(t *testing.T) {
	eachCase(t, "duration.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input struct {
			Value any `json:"value"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Milliseconds *int64         `json:"milliseconds"`
			Error        *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		text, isString := input.Value.(string)
		if !isString {
			// The typed parser takes only strings; a non-string value is
			// refused where it can occur, in the configuration.
			if expect.Error == nil {
				t.Fatal("a non-string duration must be invalid")
			}
			raw := map[string]any{}
			for key, value := range defaultConfig {
				raw[key] = value
			}
			raw["timeout"] = input.Value
			_, err := nr.LoadConfig(raw)
			assertError(t, err, &expectedError{Category: nr.CategoryConfigInvalid})
			return
		}
		parsed, err := nr.ParseDuration(text)
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			return
		}
		if err != nil || parsed.Milliseconds() != *expect.Milliseconds {
			t.Fatalf("parsed %v (%v), want %dms", parsed, err, *expect.Milliseconds)
		}
	})
}

// chunkReader returns one vector chunk per Read, including empty ones.
type chunkReader struct{ chunks [][]byte }

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(c.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[0])
	c.chunks[0] = c.chunks[0][n:]
	if len(c.chunks[0]) == 0 {
		c.chunks = c.chunks[1:]
	}
	return n, nil
}

func TestBodyDigest(t *testing.T) {
	eachCase(t, "body-digest.json", func(t *testing.T, _ map[string]json.RawMessage, c vectorCase) {
		var input struct {
			BodySHA256 string       `json:"body_sha256"`
			Chunks     []*bodyValue `json:"chunks"`
		}
		unmarshal(t, c.Input, &input)
		var expect struct {
			Body  *bodyValue     `json:"body"`
			Error *expectedError `json:"error"`
		}
		unmarshal(t, c.Expect, &expect)
		source := &chunkReader{}
		var whole []byte
		for _, chunk := range input.Chunks {
			data := chunk.bytes(t)
			source.chunks = append(source.chunks, data)
			whole = append(whole, data...)
		}
		reader := nr.NewDigestReader(source, input.BodySHA256)
		received, err := io.ReadAll(reader)
		if expect.Error != nil {
			assertError(t, err, expect.Error)
			if !errors.Is(err, nr.ErrDigestMismatch) || reader.Verified() {
				t.Fatalf("mismatch not reported as body_digest_mismatch: %v", err)
			}
			// The consumer never receives the final bytes of a mismatching body.
			if len(whole) > 0 && bytes.Equal(received, whole) {
				t.Fatal("the consumer received the whole mismatching body")
			}
			return
		}
		if err != nil || !reader.Verified() {
			t.Fatalf("verified=%v err=%v", reader.Verified(), err)
		}
		if want := expect.Body.bytes(t); !bytes.Equal(received, want) && !(len(received) == 0 && len(want) == 0) {
			t.Fatalf("consumer received %q, want %q", received, want)
		}
	})
}

// Every vector file must have a runner above; a new kind fails until one is
// added.
func TestEveryVectorFileHasARunner(t *testing.T) {
	runners := map[string]bool{
		"observed-request": true, "discovery": true, "authority-request": true,
		"authorization-decision": true, "authentication-decision": true, "principal": true,
		"callback-auth": true, "validate": true, "validation-response": true, "revocation": true,
		"config": true, "duration": true, "body-digest": true, "grant-status": true,
		"grant-table": true, "render": true, "trust-store": true,
	}
	paths, err := filepath.Glob(filepath.Join(vectorsDir(t), "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	var missing []string
	for _, path := range paths {
		file := loadVectors(t, filepath.Base(path))
		if !runners[file.Kind] {
			missing = append(missing, file.Kind)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 || len(paths) != len(runners) {
		t.Fatalf("vector kinds without a runner: %v (%d files, %d runners)", missing, len(paths), len(runners))
	}
}
