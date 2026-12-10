package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
)

func TestSigningKeysRequiresSignerAndTracksLiveRegistry(t *testing.T) {
	m := newAttestedMCP(t)
	cfg := m.server.config
	cfg.Server.PublicOrigin = "https://authority.example"
	// Issuers live in the stored operator policy, not YAML, once imported.
	policy, revision, _, err := m.persistent.Policy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	policy.PrincipalIssuers = []config.PrincipalIssuerConfig{{ID: "issuer", Enabled: true, PublicKeys: []string{encodedPublic(m.relayKey)}, AgentIDPrefix: "issuer.", RuntimeID: "issued-runtime"}}
	if _, err := m.persistent.SavePolicy(t.Context(), policy, revision, []string{"principal_issuers"}, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	m.server.authority = authority.New(cfg, m.persistent)
	handler := m.server.ServiceHandler()
	lookup := func(id string, headers []string, status int) requestattestation.SigningKeys {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/signing-keys/"+id, nil)
		for _, h := range headers {
			req.Header.Add("Authorization", h)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("key response must not be cached")
		}
		var result requestattestation.SigningKeys
		if status == 200 && json.Unmarshal(rec.Body.Bytes(), &result) != nil {
			t.Fatal("invalid keys")
		}
		return result
	}
	proof, err := requestattestation.SignSigningKeysProof(m.arkKey, "host-signer", cfg.Server.PublicOrigin, "/v1/signing-keys/fossil", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	token := []string{requestattestation.SigningKeysProofScheme + proof}
	lookup("fossil", nil, 401)
	lookup("fossil", []string{"Bearer invalid"}, 401)
	lookup("fossil", append(append([]string{}, token...), token...), 401)
	result := lookup("fossil", token, 200)
	if !result.Enabled || !reflect.DeepEqual(result.PublicKeys, []string{encodedPublic(m.agentKey)}) || result.RuntimeID != "" {
		t.Fatalf("keys=%+v", result)
	}
	// Rotate the live registration without recreating the authority.
	if err := m.persistent.SaveAgent(t.Context(), config.AgentConfig{ID: "fossil", Enabled: true, PublicKeys: []string{encodedPublic(m.arkKey)}}, false, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	result = lookup("fossil", token, 200)
	if !reflect.DeepEqual(result.PublicKeys, []string{encodedPublic(m.arkKey)}) {
		t.Fatal("stale keys returned")
	}
	if err := m.persistent.SaveAgent(t.Context(), config.AgentConfig{ID: "fossil", Enabled: false, PublicKeys: []string{encodedPublic(m.arkKey)}}, false, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"fossil", "unknown", "unknown.principal"} {
		proof, err := requestattestation.SignSigningKeysProof(m.arkKey, "host-signer", cfg.Server.PublicOrigin, "/v1/signing-keys/"+id, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		result = lookup(id, []string{requestattestation.SigningKeysProofScheme + proof}, 200)
		if result.Enabled || len(result.PublicKeys) != 0 {
			t.Fatalf("disabled/unknown identity returned keys: %+v", result)
		}
	}
	issuerProof, err := requestattestation.SignSigningKeysProof(m.arkKey, "host-signer", cfg.Server.PublicOrigin, "/v1/signing-keys/issuer.alice", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuerToken := []string{requestattestation.SigningKeysProofScheme + issuerProof}
	result = lookup("issuer.alice", issuerToken, 200)
	if !result.Enabled || result.RuntimeID != "issued-runtime" || !reflect.DeepEqual(result.PublicKeys, []string{encodedPublic(m.relayKey)}) {
		t.Fatalf("issuer=%+v", result)
	}
	if err := m.persistent.SaveAgent(t.Context(), config.AgentConfig{ID: "issuer.alice", Enabled: false}, true, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if result = lookup("issuer.alice", issuerToken, 200); result.Enabled || len(result.PublicKeys) != 0 {
		t.Fatal("disabled issuer principal returned keys")
	}
	lookup("issuer.alice", token, 401) // Proof cannot select another identity.
	policy, revision, _, err = m.persistent.Policy(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	policy.RequestSigners[0].Enabled = false
	if _, err := m.persistent.SavePolicy(t.Context(), policy, revision, []string{"request_signers"}, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	m.server.authority = authority.New(cfg, m.persistent)
	lookup("fossil", token, 401)
	// No corresponding public endpoint.
	rec := httptest.NewRecorder()
	m.server.PublicHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/v1/signing-keys/fossil", nil))
	if rec.Code != 404 {
		t.Fatalf("public listener status=%d", rec.Code)
	}
}
