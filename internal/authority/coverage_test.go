package authority

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

type coverageHarness struct {
	t         *testing.T
	authority *Authority
	store     *store.Store
	service   domain.Service
	principal identity.Principal
	agentKey  ed25519.PrivateKey
	signerKey ed25519.PrivateKey
	signerPub ed25519.PublicKey
	now       time.Time
	seeded    int
}

var coverageBinding = requestattestation.RequestBinding{Method: "POST", PathQuery: "/mcp", Headers: map[string]string{"content-type": "application/json"}, BodySHA256: requestattestation.BodyDigest([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call"}`))}

func newCoverageHarness(t *testing.T) *coverageHarness {
	t.Helper()
	agentPub, agentKey, _ := ed25519.GenerateKey(nil)
	signerPub, signerKey, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Truncate(time.Second)
	cfg := &config.Config{
		Identity:           config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString(make([]byte, 32)))},
		Requests:           config.RequestConfig{MaximumPayloadBytes: 16384, MaximumPayloadDepth: 16},
		Agents:             []config.AgentConfig{{ID: "agent-a", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(agentPub)}}},
		Services:           []config.ServiceConfig{{ID: "canary", DisplayName: "Canary", Enabled: true, ServiceTokens: []config.Secret{config.Secret("coverage-service-token-with-32-bytes")}, CallbackOrigin: "https://canary.test", ValidationCallbackToken: "coverage-callback"}},
		RequestAttestation: &config.RequestAttestationConfig{ReplayFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString(make([]byte, 32))), Signers: []config.RequestSignerConfig{{ID: "signer", Enabled: true, PublicKeys: []string{base64.RawURLEncoding.EncodeToString(signerPub)}, AllowedRuntimes: []string{"runtime"}}}},
	}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persistent.Close() })
	if err := persistent.Bootstrap(t.Context(), cfg, now); err != nil {
		t.Fatal(err)
	}
	h := &coverageHarness{t: t, authority: New(cfg, persistent), store: persistent, agentKey: agentKey, signerKey: signerKey, signerPub: signerPub, now: now}
	h.authority.now = func() time.Time { return h.now }
	h.principal = identity.Principal{AgentID: "agent-a", SessionFingerprint: identity.Fingerprint(cfg.FingerprintKey(), "session")}
	if h.service, err = persistent.AuthenticateService(t.Context(), "coverage-service-token-with-32-bytes"); err != nil {
		t.Fatal(err)
	}
	return h
}

// grant approves a request for resource. override approves it through the
// operator standing override; otherwise the requested option is approved.
func (h *coverageHarness) grant(resource string, requested domain.Option, override bool) domain.Grant {
	h.t.Helper()
	h.seeded++
	payload := json.RawMessage(fmt.Sprintf(`{"resource":%q}`, resource))
	nonce := fmt.Sprintf("coverage-nonce-%d", h.seeded)
	standing := requested.Standing
	request, _, err := h.store.CreateRequest(h.t.Context(), store.CreateRequestParams{
		Principal: h.principal, Service: h.service, Origin: "service", Channel: domain.Channel{Adapter: "ikat", Target: "channel"},
		Input:      domain.GrantRequestInput{Purpose: "coverage", Type: "canary.read", Payload: payload, Scope: requested.Scope, Standing: &standing, TTLSeconds: requested.TTLSeconds},
		RawPayload: payload, Requested: requested, CanonicalPayload: payload,
		Validation:    domain.ValidationResponse{Valid: true, CanonicalType: "canary.read", CanonicalPayload: payload, RequestedOption: requested, Display: domain.Display{Title: "Canary", Summary: "Read"}},
		DecisionNonce: nonce, Now: h.now, LifetimeSeconds: 3600,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	var grant *domain.Grant
	if override {
		if err := h.store.IssueOperatorNonce(h.t.Context(), request.ID, nonce+"-operator"); err != nil {
			h.t.Fatal(err)
		}
		_, grant, err = h.store.DecideOperator(h.t.Context(), request.ID, nonce+"-operator", "operator", domain.Option{Scope: domain.ScopeAgent, Standing: true}, true, true, h.now)
	} else {
		_, grant, err = h.store.Decide(h.t.Context(), request.ID, nonce, "approver", requested, true, h.now)
	}
	if err != nil || grant == nil {
		h.t.Fatalf("grant=%#v err=%v", grant, err)
	}
	return *grant
}

func (h *coverageHarness) attestation(jti string) string {
	h.t.Helper()
	assertion, err := requestattestation.SignLocalAssertion(h.agentKey, requestattestation.LocalAssertionClaims{Version: requestattestation.LocalAssertionVersion, AgentID: "agent-a", SessionID: "session", RuntimeID: "runtime", Audience: requestattestation.LocalAudience, IssuedAt: h.now.Unix(), ExpiresAt: h.now.Add(time.Minute).Unix()})
	if err != nil {
		h.t.Fatal(err)
	}
	token, err := requestattestation.SignAttestation(h.signerKey, requestattestation.KeyID(h.signerPub), requestattestation.AttestationClaims{Version: requestattestation.AttestationVersion, SignerID: "signer", Assertion: assertion, ServiceID: "canary", Request: coverageBinding, JTI: jti, IssuedAt: h.now.Unix(), ExpiresAt: h.now.Add(30 * time.Second).Unix()})
	if err != nil {
		h.t.Fatal(err)
	}
	return token
}

func (h *coverageHarness) attested(attestation, resource string, scope domain.Scope, detail string) requestattestation.AuthorizationResponse {
	h.t.Helper()
	response, err := h.authority.AuthorizeAttested(h.t.Context(), h.service, requestattestation.AuthorizationRequest{
		Version: requestattestation.AuthorizationVersion, Attestation: attestation, Observed: coverageBinding,
		Capability:     requestattestation.Capability{Type: "canary.read", Payload: json.RawMessage(fmt.Sprintf(`{"resource":%q}`, resource)), Scope: scope},
		ResponseDetail: detail,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return response
}

func (h *coverageHarness) legacy(resource string, scope domain.Scope, detail string) domain.AuthorizationResult {
	h.t.Helper()
	result, err := h.authority.Authorize(h.t.Context(), h.service, h.principal, AuthorizeInput{Scope: scope, Type: "canary.read", Payload: json.RawMessage(fmt.Sprintf(`{"resource":%q}`, resource)), ResponseDetail: detail})
	if err != nil {
		h.t.Fatal(err)
	}
	return result
}

func jsonKeys(t *testing.T, value any) string {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &object); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(object))
	for key := range object {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// The keys every V1 response carried before coverage reporting existed.
const (
	attestedAllowKeys = "allowed,correlation_id,expires_at,grant_id,retry,scope,version"
	attestedDenyKeys  = "allowed,correlation_id,expires_at,reason,retry,scope,version"
	legacyAllowKeys   = "allowed,expires_at,grant_id,scope"
	legacyDenyKeys    = "allowed,expires_at,reason,scope"
)

func TestAttestedSessionAsksGetCoverageAndKeepTheV1Shape(t *testing.T) {
	h := newCoverageHarness(t)
	ttl := int64(600)
	override := h.grant("lease", domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}, true)
	agentTTL := int64(3600)
	agentFinite := h.grant("finite", domain.Option{Scope: domain.ScopeAgent, TTLSeconds: &agentTTL}, false)
	lease := h.now.Add(24 * time.Hour).Unix()

	// An omitted scope is a session ask: the override of a time-limited
	// request is reported as a session lease through the V1 fields only.
	omitted := h.attested(h.attestation("coverage-omitted-0000000001"), "lease", "", "")
	if !omitted.Allowed || omitted.GrantID != override.ID || omitted.Scope != domain.ScopeSession || omitted.ExpiresAt == nil || *omitted.ExpiresAt != lease || omitted.Retry {
		t.Fatalf("omitted scope=%+v", omitted)
	}
	if keys := jsonKeys(t, omitted); keys != attestedAllowKeys {
		t.Fatalf("default allow keys=%s", keys)
	}
	session := h.attested(h.attestation("coverage-session-0000000001"), "finite", domain.ScopeSession, "")
	if !session.Allowed || session.GrantID != agentFinite.ID || session.Scope != domain.ScopeAgent || session.ExpiresAt == nil || *session.ExpiresAt != h.now.Add(time.Hour).Unix() {
		t.Fatalf("agent finite grant over session ask=%+v", session)
	}

	// The opt-in adds the coverage fields.
	detailed := h.attested(h.attestation("coverage-detailed-000000001"), "lease", domain.ScopeSession, domain.ResponseDetailCoverage)
	if keys := jsonKeys(t, detailed); keys != "allowed,correlation_id,covered_by,expires_at,grant_id,overridden,retry,scope,standing,version" {
		t.Fatalf("coverage allow keys=%s", keys)
	}
	if detailed.CoveredBy == nil || *detailed.CoveredBy != domain.ScopeSession || detailed.Standing == nil || *detailed.Standing || detailed.Overridden == nil || !*detailed.Overridden || *detailed.ExpiresAt != lease {
		t.Fatalf("coverage lease=%+v", detailed)
	}

	// An explicit agent ask keeps today's semantics exactly: the stored
	// agent-scoped standing grant, no lease, and the V1 field set.
	agent := h.attested(h.attestation("coverage-agent-00000000001"), "lease", domain.ScopeAgent, "")
	if !agent.Allowed || agent.GrantID != override.ID || agent.Scope != domain.ScopeAgent || agent.ExpiresAt != nil {
		t.Fatalf("agent ask=%+v", agent)
	}
	if keys := jsonKeys(t, agent); keys != attestedAllowKeys {
		t.Fatalf("agent ask keys=%s", keys)
	}
	agentDetailed := h.attested(h.attestation("coverage-agent-detail-00001"), "lease", domain.ScopeAgent, domain.ResponseDetailCoverage)
	if agentDetailed.CoveredBy == nil || *agentDetailed.CoveredBy != domain.ScopeAgent || agentDetailed.Standing == nil || !*agentDetailed.Standing || agentDetailed.Overridden == nil || !*agentDetailed.Overridden || agentDetailed.ExpiresAt != nil {
		t.Fatalf("agent ask coverage=%+v", agentDetailed)
	}

	denied := h.attested(h.attestation("coverage-denied-0000000001"), "missing", "", "")
	if denied.Allowed || denied.Reason != "no_matching_grant" || denied.Scope != domain.ScopeSession {
		t.Fatalf("deny=%+v", denied)
	}
	if keys := jsonKeys(t, denied); keys != attestedDenyKeys {
		t.Fatalf("default deny keys=%s", keys)
	}
	deniedDetailed := h.attested(h.attestation("coverage-denied-detail-0001"), "missing", "", domain.ResponseDetailCoverage)
	if keys := jsonKeys(t, deniedDetailed); keys != "allowed,correlation_id,expires_at,overridden,reason,retry,scope,standing,version" {
		t.Fatalf("coverage deny keys=%s", keys)
	}

	invalid := h.attested(h.attestation("coverage-invalid-detail-001"), "lease", "", "everything")
	if invalid.Allowed || invalid.Reason != "request_attestation_invalid" {
		t.Fatalf("invalid response_detail=%+v", invalid)
	}

	// The lease rolls forward with every check.
	h.now = h.now.Add(36 * time.Hour)
	later := h.attested(h.attestation("coverage-later-00000000001"), "lease", "", "")
	if !later.Allowed || later.Scope != domain.ScopeSession || *later.ExpiresAt != h.now.Add(24*time.Hour).Unix() {
		t.Fatalf("rolled lease=%+v", later)
	}
}

func TestAttestedFingerprintCanonicalizesEffectiveScope(t *testing.T) {
	h := newCoverageHarness(t)
	h.grant("status", domain.Option{Scope: domain.ScopeAgent, Standing: true}, false)
	token := h.attestation("coverage-fingerprint-00001")
	first := h.attested(token, "status", "", "")
	if !first.Allowed || first.Retry {
		t.Fatalf("first=%+v", first)
	}
	explicit := h.attested(token, "status", domain.ScopeSession, "")
	if !explicit.Allowed || !explicit.Retry {
		t.Fatalf("omitted and session scope must share a fingerprint: %+v", explicit)
	}
	fallback, err := h.authority.AuthorizeAttested(t.Context(), h.service, requestattestation.AuthorizationRequest{
		Version: requestattestation.AuthorizationVersion, Attestation: token, Observed: coverageBinding,
		Capability: requestattestation.Capability{Type: "canary.read", Payload: json.RawMessage(`{"resource":"status"}`), Scope: domain.ScopeSession, AllowAgentFallback: true},
	})
	if err != nil || !fallback.Allowed || !fallback.Retry {
		t.Fatalf("allow_agent_fallback must not change the fingerprint: %+v %v", fallback, err)
	}
	for name, response := range map[string]requestattestation.AuthorizationResponse{
		"agent scope":     h.attested(token, "status", domain.ScopeAgent, ""),
		"response detail": h.attested(token, "status", "", domain.ResponseDetailCoverage),
	} {
		if response.Allowed || response.Reason != "replay_conflict" {
			t.Fatalf("%s reused a session-ask attestation: %+v", name, response)
		}
	}
}

func TestRejectAgentScopeChecksSwitch(t *testing.T) {
	h := newCoverageHarness(t)
	grant := h.grant("status", domain.Option{Scope: domain.ScopeAgent, Standing: true}, false)
	h.authority.cfg().Authorization.RejectAgentScopeChecks = true
	token := h.attestation("coverage-switch-0000000001")
	rejected := h.attested(token, "status", domain.ScopeAgent, "")
	if rejected.Allowed || rejected.Reason != AgentScopeRejectedReason || rejected.GrantID != "" {
		t.Fatalf("agent ask with switch on=%+v", rejected)
	}
	// The rejection happens before the replay claim, so the attestation can
	// still be used for a session ask.
	session := h.attested(token, "status", "", "")
	if !session.Allowed || session.Retry || session.GrantID != grant.ID {
		t.Fatalf("session ask after rejection=%+v", session)
	}
	if result := h.legacy("status", domain.ScopeAgent, ""); result.Allowed || result.Reason != AgentScopeRejectedReason {
		t.Fatalf("legacy agent ask with switch on=%+v", result)
	}
	if result := h.legacy("status", "", ""); !result.Allowed || result.GrantID != grant.ID {
		t.Fatalf("legacy session ask with switch on=%+v", result)
	}
	h.authority.cfg().Authorization.RejectAgentScopeChecks = false
	if result := h.legacy("status", domain.ScopeAgent, ""); !result.Allowed || result.Scope != domain.ScopeAgent {
		t.Fatalf("legacy agent ask with switch off=%+v", result)
	}
}

func TestLegacyAuthorizeSessionSemanticsAndShape(t *testing.T) {
	h := newCoverageHarness(t)
	ttl := int64(600)
	override := h.grant("lease", domain.Option{Scope: domain.ScopeSession, TTLSeconds: &ttl}, true)
	standing := h.grant("standing", domain.Option{Scope: domain.ScopeAgent, Standing: true}, true)

	omitted := h.legacy("lease", "", "")
	if !omitted.Allowed || omitted.GrantID != override.ID || omitted.Scope != domain.ScopeSession || omitted.ExpiresAt == nil || !omitted.ExpiresAt.Equal(h.now.Add(24*time.Hour)) {
		t.Fatalf("legacy lease=%+v", omitted)
	}
	if keys := jsonKeys(t, omitted); keys != legacyAllowKeys {
		t.Fatalf("legacy default allow keys=%s", keys)
	}
	detailed := h.legacy("lease", domain.ScopeSession, domain.ResponseDetailCoverage)
	if keys := jsonKeys(t, detailed); keys != "allowed,covered_by,expires_at,grant_id,overridden,scope,standing" {
		t.Fatalf("legacy coverage keys=%s", keys)
	}
	if *detailed.CoveredBy != domain.ScopeSession || *detailed.Standing || !*detailed.Overridden {
		t.Fatalf("legacy coverage=%+v", detailed)
	}
	agent := h.legacy("lease", domain.ScopeAgent, "")
	if !agent.Allowed || agent.Scope != domain.ScopeAgent || agent.ExpiresAt != nil {
		t.Fatalf("legacy agent ask=%+v", agent)
	}
	if keys := jsonKeys(t, agent); keys != legacyAllowKeys {
		t.Fatalf("legacy agent ask keys=%s", keys)
	}
	standingOverride := h.legacy("standing", "", domain.ResponseDetailCoverage)
	if !standingOverride.Allowed || standingOverride.GrantID != standing.ID || standingOverride.Scope != domain.ScopeAgent || standingOverride.ExpiresAt != nil || !*standingOverride.Standing || !*standingOverride.Overridden || *standingOverride.CoveredBy != domain.ScopeAgent {
		t.Fatalf("legacy standing override=%+v", standingOverride)
	}
	denied := h.legacy("missing", "", "")
	if keys := jsonKeys(t, denied); denied.Allowed || keys != legacyDenyKeys {
		t.Fatalf("legacy deny=%+v keys=%s", denied, keys)
	}
	if result := h.legacy("lease", "", "everything"); result.Allowed || result.Reason != "payload_invalid" {
		t.Fatalf("legacy invalid response_detail=%+v", result)
	}
	if result := h.legacy("lease", "global", ""); result.Allowed || result.Reason != "scope_invalid" {
		t.Fatalf("legacy invalid scope=%+v", result)
	}
}
