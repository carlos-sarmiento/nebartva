package authority

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/domain"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/pkg/nebartvamint"
)

type mintVectorFile struct {
	Seeds   map[string]string `json:"seeds"`
	Vectors []struct {
		Name   string          `json:"name"`
		Claims json.RawMessage `json:"claims"`
		Token  string          `json:"token"`
	} `json:"vectors"`
}

func readMintVectors(t *testing.T, name string) mintVectorFile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "pkg", "nebartvamint", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	var file mintVectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	return file
}

// mintVectorKey rebuilds a vector key from its seed: ML-DSA-65, or the
// deprecated Ed25519 when ed is set.
func mintVectorKey(t *testing.T, file mintVectorFile, name string, ed bool) crypto.Signer {
	t.Helper()
	seed, err := base64.RawURLEncoding.DecodeString(file.Seeds[name])
	if err != nil || len(seed) != 32 {
		t.Fatalf("seed %s", name)
	}
	if ed {
		return ed25519.NewKeyFromSeed(seed)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// TestMintVectorsVerify proves the committed pkg/nebartvamint vectors against
// the real verifiers, so the minting format is the format Nebartva accepts.
// The ML-DSA-65 set is current; the Ed25519 set is deprecated and kept only
// until existing runtimes migrate.
func TestMintVectorsVerify(t *testing.T) {
	t.Run("ML-DSA-65", func(t *testing.T) { verifyMintVectors(t, "vectors-mldsa65.json", false) })
	t.Run("Ed25519-deprecated", func(t *testing.T) { verifyMintVectors(t, "vectors.json", true) })
}

// TestMintVectorsRejectOtherAlgorithm configures each principal with the
// other algorithm's key from the same seed: no token verifies.
func TestMintVectorsRejectOtherAlgorithm(t *testing.T) {
	file := readMintVectors(t, "vectors-mldsa65.json")
	edPublic := func(name string) string { return nebartvamint.PublicKey(mintVectorKey(t, file, name, true).Public()) }
	h := newIlekunHarness(t, func(cfg *config.Config) {
		cfg.Agents[0].PublicKeys = []string{edPublic("fossil-agent")}
		cfg.PrincipalIssuers[0].PublicKeys = []string{edPublic("ilekun-issuer")}
		cfg.RequestAttestation.Signers[0].PublicKeys = []string{edPublic("host-key")}
		cfg.RequestAttestation.Signers[1].PublicKeys = []string{edPublic("ilekun-signer"), edPublic("ilekun-relay")}
	})
	h.now = time.Unix(1788100000+5, 0).UTC()
	skew := h.authority.cfg().AttestationFutureClockSkew()
	for _, item := range file.Vectors {
		switch item.Name {
		case "issuer-local-session", "agent-local-session", "agent-local-session-channel":
			if _, _, err := requestattestation.VerifyLocalAssertion(item.Token, h.authority.principals, h.now, skew); err == nil {
				t.Fatalf("%s verified with an Ed25519 key", item.Name)
			}
		case "issuer-agent-session":
			if _, err := h.authority.VerifyAgent(item.Token); err == nil {
				t.Fatalf("%s verified with an Ed25519 key", item.Name)
			}
		case "issuer-approval-session-operator":
			if _, _, err := h.authority.VerifyApprovalSession(item.Token); err == nil {
				t.Fatalf("%s verified with an Ed25519 key", item.Name)
			}
		}
	}
	// The same check the other way round: Ed25519 tokens against ML-DSA-65
	// keys, with the kid and alg swapped into an ML-DSA-65 header.
	legacy := readMintVectors(t, "vectors.json")
	mlPublic := func(name string) string {
		return nebartvamint.PublicKey(mintVectorKey(t, legacy, name, false).Public())
	}
	h = newIlekunHarness(t, func(cfg *config.Config) {
		cfg.Agents[0].PublicKeys = []string{mlPublic("fossil-agent")}
		cfg.PrincipalIssuers[0].PublicKeys = []string{mlPublic("ilekun-issuer")}
	})
	h.now = time.Unix(1788100000+5, 0).UTC()
	for _, item := range legacy.Vectors {
		if item.Name == "issuer-agent-session" {
			if _, err := h.authority.VerifyAgent(item.Token); err == nil {
				t.Fatal("Ed25519 agent session verified with an ML-DSA-65 key")
			}
		}
		if item.Name == "issuer-local-session" {
			if _, _, err := requestattestation.VerifyLocalAssertion(item.Token, h.authority.principals, h.now, skew); err == nil {
				t.Fatal("Ed25519 local session verified with an ML-DSA-65 key")
			}
		}
	}
}

func verifyMintVectors(t *testing.T, name string, ed bool) {
	file := readMintVectors(t, name)
	tokens := map[string]string{}
	for _, item := range file.Vectors {
		tokens[item.Name] = item.Token
	}
	vectorPublicKey := func(name string) string {
		return nebartvamint.PublicKey(mintVectorKey(t, file, name, ed).Public())
	}
	h := newIlekunHarness(t, func(cfg *config.Config) {
		cfg.Agents[0].PublicKeys = []string{vectorPublicKey("fossil-agent")}
		cfg.PrincipalIssuers[0].PublicKeys = []string{vectorPublicKey("ilekun-issuer")}
		cfg.RequestAttestation.Signers[0].PublicKeys = []string{vectorPublicKey("host-key")}
		cfg.RequestAttestation.Signers[1].PublicKeys = []string{vectorPublicKey("ilekun-signer"), vectorPublicKey("ilekun-relay")}
	})
	h.now = time.Unix(1788100000+5, 0).UTC()
	skew := h.authority.cfg().AttestationFutureClockSkew()

	local, _, err := requestattestation.VerifyLocalAssertion(tokens["issuer-local-session"], h.authority.principals, h.now, skew)
	if err != nil || local.AgentID != "ilekun.clover-laptop" || local.RuntimeID != "ilekun" {
		t.Fatalf("issuer local session: %#v %v", local, err)
	}
	approval, approvalChannel, err := h.authority.VerifyApprovalSession(tokens["issuer-approval-session-operator"])
	if err != nil || approval.AgentID != "ilekun.clover-laptop" || approvalChannel.Adapter != "operator" || approvalChannel.Target != "ui" {
		t.Fatalf("issuer approval session: %#v %#v %v", approval, approvalChannel, err)
	}
	legacy, err := h.authority.VerifyAgent(tokens["issuer-agent-session"])
	if err != nil || legacy.AgentID != "ilekun.clover-laptop" || legacy.SessionFingerprint != approval.SessionFingerprint {
		t.Fatalf("issuer agent session: %#v %v", legacy, err)
	}
	agentLocal, _, err := requestattestation.VerifyLocalAssertion(tokens["agent-local-session"], h.authority.principals, h.now, skew)
	if err != nil || agentLocal.AgentID != "fossil" || agentLocal.SessionID != "fossil-session-0001&<>" {
		t.Fatalf("agent local session: %#v %v", agentLocal, err)
	}

	claimsOf := func(name string, destination any) {
		for _, item := range file.Vectors {
			if item.Name == name {
				if err := json.Unmarshal(item.Claims, destination); err != nil {
					t.Fatal(err)
				}
				return
			}
		}
		t.Fatalf("vector %s missing", name)
	}
	var attestation requestattestation.AttestationClaims
	claimsOf("issuer-request-attestation", &attestation)
	verified, err := h.authority.verifyBoundRequest(t.Context(), "gostore", tokens["issuer-request-attestation"], attestation.Request)
	if err != nil || verified.Principal.AgentID != "ilekun.clover-laptop" || verified.Relay != nil {
		t.Fatalf("issuer request attestation: %#v %v", verified.Principal, err)
	}
	var inbound requestattestation.AttestationClaims
	claimsOf("agent-inbound-attestation", &inbound)
	verified, err = h.authority.verifyBoundRequest(t.Context(), "ilekun", tokens["agent-inbound-attestation"], inbound.Request)
	if err != nil || verified.Principal.AgentID != "fossil" {
		t.Fatalf("agent inbound attestation: %#v %v", verified.Principal, err)
	}
	var relayed requestattestation.RelayedAttestationClaims
	claimsOf("relayed-attestation", &relayed)
	// The relay's own service must consume the inbound attestation first.
	if _, err := h.authority.verifyBoundRequest(t.Context(), "gostore", tokens["relayed-attestation"], relayed.Request); err == nil || err.Error() != RelayInboundUnconsumedReason {
		t.Fatalf("relayed vector before inbound consumption: %v", err)
	}
	if authenticated, err := h.authority.AuthenticateAttested(t.Context(), h.services["ilekun"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: tokens["agent-inbound-attestation"], Observed: inbound.Request}); err != nil || !authenticated.Authenticated {
		t.Fatalf("inbound vector authentication: %#v %v", authenticated, err)
	}
	verified, err = h.authority.verifyBoundRequest(t.Context(), "gostore", tokens["relayed-attestation"], relayed.Request)
	if err != nil || verified.Principal.AgentID != "fossil" || verified.Relay == nil || verified.ReplaySignerID() != "relay:ilekun" || verified.JTI() != "relayed-attestation-0001" {
		t.Fatalf("relayed attestation: %#v %v", verified.Principal, err)
	}
	// The vectors are bound to their audiences.
	if _, err := h.authority.verifyBoundRequest(t.Context(), "scribe", tokens["relayed-attestation"], relayed.Request); err == nil {
		t.Fatal("relayed vector accepted for another service")
	}

	// A request_grant call relayed to the authority's own MCP endpoint: the
	// approval channel comes from the nested local session.
	channelLocal, _, err := requestattestation.VerifyLocalAssertion(tokens["agent-local-session-channel"], h.authority.principals, h.now, skew)
	if err != nil || channelLocal.ApprovalChannel == nil || *channelLocal.ApprovalChannel != (domain.Channel{Adapter: "ikat", Target: "room-0001"}) {
		t.Fatalf("agent local session with channel: %#v %v", channelLocal, err)
	}
	inbound = requestattestation.AttestationClaims{}
	claimsOf("agent-authority-inbound-attestation", &inbound)
	if authenticated, err := h.authority.AuthenticateAttested(t.Context(), h.services["ilekun"], requestattestation.AuthenticationRequest{Version: requestattestation.AuthenticationVersion, Attestation: tokens["agent-authority-inbound-attestation"], Observed: inbound.Request}); err != nil || !authenticated.Authenticated {
		t.Fatalf("authority inbound vector authentication: %#v %v", authenticated, err)
	}
	relayed = requestattestation.RelayedAttestationClaims{}
	claimsOf("relayed-authority-attestation", &relayed)
	caller, err := h.authority.AuthenticateAuthorityRequest(t.Context(), tokens["relayed-authority-attestation"], relayed.Request)
	if err != nil || caller.Principal.AgentID != "fossil" || caller.RelayID != "ilekun" || caller.ApprovalChannel == nil || caller.ApprovalChannel.Target != "room-0001" {
		t.Fatalf("relayed authority attestation: %#v %v", caller, err)
	}
	if _, err := nebartvamint.LocalSession(nil, nebartvamint.LocalSessionClaims{}); err == nil {
		t.Fatal("minting without a key succeeded")
	}
}
