package contracts_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/duration"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

// The resource conformance vectors (conformance/resource) describe what a
// resource service sends to and accepts from the authority. These tests
// check them against the authority's own wire types so the vectors cannot
// drift from the server: every request body a vector expects a service to
// send decodes strictly into the authority's request type and its binding
// passes the authority's validation, every answer a vector expects a service
// to accept is one the authority's response type can carry, and the
// duration vectors agree with the authority's parser.

type resourceVectorFile struct {
	Suite string            `json:"suite"`
	Kind  string            `json:"kind"`
	Cases []json.RawMessage `json:"cases"`
}

func resourceVectors(t *testing.T, name string) []map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "conformance", "resource", name))
	if err != nil {
		t.Fatal(err)
	}
	var file resourceVectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	if file.Suite != "nebartva.resource-conformance.v1" || len(file.Cases) == 0 {
		t.Fatalf("%s: suite=%q cases=%d", name, file.Suite, len(file.Cases))
	}
	cases := make([]map[string]json.RawMessage, 0, len(file.Cases))
	for _, raw := range file.Cases {
		var value map[string]json.RawMessage
		if err := json.Unmarshal(raw, &value); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		cases = append(cases, value)
	}
	return cases
}

func caseName(value map[string]json.RawMessage) string {
	var name string
	_ = json.Unmarshal(value["name"], &name)
	return name
}

func member(t *testing.T, raw json.RawMessage, path ...string) json.RawMessage {
	t.Helper()
	for _, key := range path {
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return nil
		}
		raw = object[key]
	}
	return raw
}

func TestResourceObservedBindingsAreValid(t *testing.T) {
	for _, vector := range resourceVectors(t, "observed-request.json") {
		observed := member(t, vector["expect"], "observed")
		if observed == nil {
			continue
		}
		var binding requestattestation.RequestBinding
		if err := requestattestation.DecodeStrict(observed, 64*1024, &binding); err != nil {
			t.Errorf("%s: observed does not decode strictly: %v", caseName(vector), err)
			continue
		}
		if err := requestattestation.ValidateBinding(binding); err != nil {
			t.Errorf("%s: authority rejects observed binding: %v", caseName(vector), err)
		}
	}
}

// TestResourceLocallyInvalidBindingsAreRejectedByTheAuthority keeps the
// packages' local binding validation (400 request_invalid) no stricter than
// the authority: every such vector describes a binding the authority would
// refuse anyway.
func TestResourceLocallyInvalidBindingsAreRejectedByTheAuthority(t *testing.T) {
	for _, vector := range resourceVectors(t, "observed-request.json") {
		var category string
		_ = json.Unmarshal(member(t, vector["expect"], "error", "category"), &category)
		if category != "request_invalid" {
			continue
		}
		var input struct {
			Method  string      `json:"method"`
			Target  string      `json:"target"`
			Headers [][2]string `json:"headers"`
			Body    *struct {
				UTF8 string `json:"utf8"`
			} `json:"body"`
			BodySHA256 string `json:"body_sha256"`
		}
		if err := json.Unmarshal(vector["input"], &input); err != nil {
			t.Fatalf("%s: %v", caseName(vector), err)
		}
		binding := requestattestation.RequestBinding{Method: input.Method, PathQuery: input.Target, Headers: map[string]string{}, BodySHA256: input.BodySHA256}
		if binding.BodySHA256 == "" {
			body := ""
			if input.Body != nil {
				body = input.Body.UTF8
			}
			binding.BodySHA256 = requestattestation.BodyDigest([]byte(body))
		}
		for _, header := range input.Headers {
			name := strings.ToLower(header[0])
			if name == "content-type" || name == "idempotency-key" {
				binding.Headers[name] = header[1]
			}
		}
		binding.IdempotencyKey = binding.Headers["idempotency-key"]
		if err := requestattestation.ValidateBinding(binding); err == nil {
			t.Errorf("%s: the authority accepts a binding the vector refuses locally", caseName(vector))
		}
	}
}

func TestResourceGrantStatusAnswersDecodeStrictly(t *testing.T) {
	for _, vector := range resourceVectors(t, "grant-status.json") {
		if member(t, vector["expect"], "status") == nil {
			continue
		}
		var status domain.GrantStatus
		if err := requestattestation.DecodeStrict(member(t, vector["expect"], "status"), 64*1024, &status); err != nil {
			t.Errorf("%s: expected status is not the authority's shape: %v", caseName(vector), err)
		}
	}
}

func TestResourceAuthorityRequestsDecodeStrictly(t *testing.T) {
	for _, vector := range resourceVectors(t, "authority-request.json") {
		if member(t, vector["expect"], "usage_error") != nil {
			// A usage error never reaches the authority.
			continue
		}
		body := member(t, vector["expect"], "authority_request", "body")
		var url string
		_ = json.Unmarshal(member(t, vector["expect"], "authority_request", "url"), &url)
		switch {
		case strings.HasSuffix(url, "/v1/request-authorize"):
			var request requestattestation.AuthorizationRequest
			if err := requestattestation.DecodeStrict(body, 128*1024, &request); err != nil {
				t.Errorf("%s: authorization request does not decode strictly: %v", caseName(vector), err)
				continue
			}
			if request.Version != requestattestation.AuthorizationVersion || !request.IncludePrincipal || request.Capability.EffectiveScope() != domain.ScopeSession {
				t.Errorf("%s: version=%q include_principal=%v scope=%q", caseName(vector), request.Version, request.IncludePrincipal, request.Capability.Scope)
			}
			if err := requestattestation.ValidateBinding(request.Observed); err != nil {
				t.Errorf("%s: authority rejects observed binding: %v", caseName(vector), err)
			}
		case strings.HasSuffix(url, "/v1/request-authenticate"):
			var request requestattestation.AuthenticationRequest
			if err := requestattestation.DecodeStrict(body, 128*1024, &request); err != nil {
				t.Errorf("%s: authentication request does not decode strictly: %v", caseName(vector), err)
				continue
			}
			if request.Version != requestattestation.AuthenticationVersion || !request.IncludePrincipal {
				t.Errorf("%s: version=%q include_principal=%v", caseName(vector), request.Version, request.IncludePrincipal)
			}
			if err := requestattestation.ValidateBinding(request.Observed); err != nil {
				t.Errorf("%s: authority rejects observed binding: %v", caseName(vector), err)
			}
		default:
			t.Errorf("%s: unexpected endpoint %q", caseName(vector), url)
		}
	}
}

func TestResourceAcceptedAnswersAreAuthorityShapes(t *testing.T) {
	checks := []struct {
		file    string
		outcome string
		decode  func([]byte) error
	}{
		{"authorization-decision.json", "allow", func(data []byte) error {
			var response requestattestation.AuthorizationResponse
			return requestattestation.DecodeStrict(data, 64*1024, &response)
		}},
		{"authentication-decision.json", "authenticated", func(data []byte) error {
			var response requestattestation.AuthenticationResponse
			return requestattestation.DecodeStrict(data, 64*1024, &response)
		}},
	}
	for _, check := range checks {
		for _, vector := range resourceVectors(t, check.file) {
			if member(t, vector["expect"], check.outcome) == nil {
				continue
			}
			body := member(t, vector["input"], "authority_response", "body")
			if body == nil {
				t.Errorf("%s/%s: an accepted answer must be a JSON body", check.file, caseName(vector))
				continue
			}
			if err := check.decode(body); err != nil {
				t.Errorf("%s/%s: the authority cannot produce this answer: %v", check.file, caseName(vector), err)
			}
		}
	}
}

// A session_id_not_permitted or principal_on_denial_not_permitted
// expectation is exactly the authority's 400 refusal of the opt-in, in the
// endpoint's own response shape.
func TestResourceOptInRefusalsAreAuthorityShapes(t *testing.T) {
	checks := map[string]func([]byte) (string, error){
		"authorization-decision.json": func(data []byte) (string, error) {
			var response requestattestation.AuthorizationResponse
			err := requestattestation.DecodeStrict(data, 64*1024, &response)
			if err == nil && (response.Version != requestattestation.AuthorizationVersion || response.Allowed || response.Retry || response.Principal != nil) {
				err = errors.New("not a refusal")
			}
			return response.Reason, err
		},
		"authentication-decision.json": func(data []byte) (string, error) {
			var response requestattestation.AuthenticationResponse
			err := requestattestation.DecodeStrict(data, 64*1024, &response)
			if err == nil && (response.Version != requestattestation.AuthenticationVersion || response.Authenticated || response.Retry || response.Principal != nil) {
				err = errors.New("not a refusal")
			}
			return response.Reason, err
		},
	}
	// A service_identity_http_only vector is usually the package's own refusal
	// of a 200 allow on an MCP path. Only the ones the authority answers with
	// 400 are its refusal shapes, so only those are checked here.
	optInRefusalCategories := map[string]bool{
		requestattestation.SessionIDNotPermittedReason:         true,
		requestattestation.PrincipalOnDenialNotPermittedReason: true,
	}
	found := 0
	for file, decode := range checks {
		for _, vector := range resourceVectors(t, file) {
			var category string
			_ = json.Unmarshal(member(t, vector["expect"], "error", "category"), &category)
			accepted := optInRefusalCategories[category] || category == requestattestation.ServiceIdentityHTTPOnlyReason
			if !accepted {
				continue
			}
			var status int
			_ = json.Unmarshal(member(t, vector["input"], "authority_response", "status"), &status)
			if !optInRefusalCategories[category] && status != http.StatusBadRequest {
				continue
			}
			found++
			reason, err := decode(member(t, vector["input"], "authority_response", "body"))
			if status != http.StatusBadRequest || err != nil || reason != category {
				t.Errorf("%s/%s: status=%d reason=%q err=%v", file, caseName(vector), status, reason, err)
			}
		}
	}
	// Three session-ID and principal-on-denial refusals, plus the four 400
	// answers the authority gives a verified service identity that asked for
	// its session ID: on an MCP path, off one, behind a mount prefix, and on
	// the authentication endpoint.
	if found != 7 {
		t.Fatalf("opt-in refusal vectors=%d", found)
	}
}

func TestResourceRevocationVectorsMatchThePush(t *testing.T) {
	for _, vector := range resourceVectors(t, "revocation.json") {
		if caseName(vector) != "authority-push" {
			continue
		}
		var notification domain.GrantRevocationNotification
		if err := requestattestation.DecodeStrict(member(t, vector["input"], "body"), 16*1024, &notification); err != nil {
			t.Fatalf("authority-push is not the authority's notification shape: %v", err)
		}
		return
	}
	t.Fatal("authority-push vector missing")
}

func TestResourceValidationAnswersDecodeStrictly(t *testing.T) {
	files := map[string][]string{"validate.json": {"response"}, "validation-response.json": {"response"}}
	for file, path := range files {
		for _, vector := range resourceVectors(t, file) {
			answer := member(t, vector["expect"], path...)
			if answer == nil {
				continue
			}
			var response domain.ValidationResponse
			if err := requestattestation.DecodeStrict(answer, 64*1024, &response); err != nil {
				t.Errorf("%s/%s: validation answer does not decode strictly: %v", file, caseName(vector), err)
				continue
			}
			if !response.Valid {
				continue
			}
			if err := response.RequestedOption.Validate(); err != nil {
				t.Errorf("%s/%s: requested option invalid: %v", file, caseName(vector), err)
			}
			for _, option := range response.ApprovalOptions {
				if err := option.Validate(); err != nil || option.Label == "" {
					t.Errorf("%s/%s: approval option invalid: %v", file, caseName(vector), err)
				}
			}
		}
	}
}

func TestResourceDurationVectorsMatchTheAuthorityParser(t *testing.T) {
	for _, vector := range resourceVectors(t, "duration.json") {
		var value any
		_ = json.Unmarshal(member(t, vector["input"], "value"), &value)
		var milliseconds *int64
		if raw := member(t, vector["expect"], "milliseconds"); raw != nil {
			var parsed int64
			if err := json.Unmarshal(raw, &parsed); err != nil {
				t.Fatal(err)
			}
			milliseconds = &parsed
		}
		text, isString := value.(string)
		parsed, err := duration.Parse(text)
		switch {
		case milliseconds == nil && isString && err == nil:
			t.Errorf("%s: authority accepts %q", caseName(vector), text)
		case milliseconds != nil && (!isString || err != nil):
			t.Errorf("%s: authority rejects %v: %v", caseName(vector), value, err)
		case milliseconds != nil && parsed.Std() != time.Duration(*milliseconds)*time.Millisecond:
			t.Errorf("%s: authority parses %q as %v", caseName(vector), text, parsed.Std())
		}
	}
}
