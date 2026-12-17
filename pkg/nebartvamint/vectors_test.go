package nebartvamint

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite testdata/vectors*.json")

// The vector sets. vectors-mldsa65.json is the set to copy. vectors.json is
// the deprecated Ed25519 set, kept unchanged only while existing runtimes
// still mint Ed25519 tokens; it is removed with Ed25519 support.
var vectorSets = []struct {
	file      string
	algorithm string
}{
	{"vectors-mldsa65.json", AlgorithmMLDSA65},
	{"vectors.json", algorithmEdDSA},
}

// VectorTime is the iat of every vector. Nebartva's tests verify the vectors
// a few seconds later.
const VectorTime = 1788100000

type vectorFile struct {
	Comment    string            `json:"comment"`
	Algorithm  string            `json:"algorithm,omitempty"`
	Seeds      map[string]string `json:"seeds"`
	PublicKeys map[string]string `json:"public_keys"`
	KeyIDs     map[string]string `json:"key_ids"`
	Vectors    []vector          `json:"vectors"`
}

type vector struct {
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Key    string          `json:"key"`
	Claims json.RawMessage `json:"claims"`
	Token  string          `json:"token"`
}

// pinnedSeeds holds seeds kept byte-for-byte when a key label was renamed,
// so the keys and every token signed with them stay identical.
var pinnedSeeds = map[string]string{
	"agent-a-key": "H6M6YpsR2Zcc8Vu2qnHJfaa1HW70PifnAI4uv-nRVfc", // gitleaks:allow (test-only seed)
}

// vectorSeed returns a fixed 32-byte test seed: the pinned seed for a label
// in pinnedSeeds, otherwise one derived from the label. Never use these keys
// outside tests.
func vectorSeed(name string) []byte {
	if pinned, ok := pinnedSeeds[name]; ok {
		seed, err := base64.RawURLEncoding.DecodeString(pinned)
		if err != nil || len(seed) != 32 {
			panic("bad pinned seed for " + name)
		}
		return seed
	}
	seed := sha256.Sum256([]byte("nebartvamint test vector key " + name))
	return seed[:]
}

// keyFromSeed builds the private key a vector seed names.
func keyFromSeed(algorithm string, seed []byte) crypto.Signer {
	if algorithm == algorithmEdDSA {
		return ed25519.NewKeyFromSeed(seed)
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		panic(err)
	}
	return key
}

func vectorKey(algorithm, name string) crypto.Signer {
	return keyFromSeed(algorithm, vectorSeed(name))
}

func buildVectors(t *testing.T, algorithm string) vectorFile {
	t.Helper()
	keys := []string{"ilekun-issuer", "ilekun-signer", "ilekun-relay", "agent-a-key", "host-key"}
	file := vectorFile{
		Comment:    "Synthetic test vectors for pkg/nebartvamint. Seeds are unpadded base64url ML-DSA-65 seeds (crypto/mldsa NewPrivateKey). ML-DSA-65 signatures are randomized: a re-minted token has the same header and payload but a different signature. Never use these keys outside tests.",
		Algorithm:  algorithm,
		Seeds:      map[string]string{},
		PublicKeys: map[string]string{},
		KeyIDs:     map[string]string{},
	}
	if algorithm == algorithmEdDSA {
		file.Comment = "Synthetic test vectors for pkg/nebartvamint. Seeds are unpadded base64url Ed25519 seeds. Never use these keys outside tests."
		file.Algorithm = ""
	}
	for _, name := range keys {
		key := vectorKey(algorithm, name)
		file.Seeds[name] = base64.RawURLEncoding.EncodeToString(vectorSeed(name))
		file.PublicKeys[name] = PublicKey(key.Public())
		file.KeyIDs[name] = KeyID(key.Public())
	}
	previous := map[string]vector{}
	if existing, err := readVectorFile(vectorFileName(algorithm)); err == nil {
		for _, item := range existing.Vectors {
			previous[item.Name] = item
		}
	}
	add := func(name, kind, key string, claims any) string {
		token, err := mintVector(kind, vectorKey(algorithm, key), claims)
		// A randomized signature changes on every mint. Keep the committed
		// token when it signs the same input with the same key, so the file
		// stays stable and nested tokens stay identical.
		if old, ok := previous[name]; ok && err == nil && signedInput(old.Token) == signedInput(token) && verifyToken(vectorKey(algorithm, key).Public(), old.Token) {
			token = old.Token
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		// The recorded claims are the exact signed payload, with defaults
		// such as version and aud filled in.
		encoded, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		file.Vectors = append(file.Vectors, vector{Name: name, Kind: kind, Key: key, Claims: encoded, Token: token})
		return token
	}

	issuerLocal := add("issuer-local-session", "local-session", "ilekun-issuer", LocalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 300})
	add("issuer-approval-session-operator", "approval-session", "ilekun-issuer", ApprovalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 300, ApprovalChannel: &OperatorChannel})
	add("issuer-agent-session", "agent-session", "ilekun-issuer", AgentSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "tok_01JABCDEF0123456789", IssuedAt: VectorTime})
	body := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"a<b&c"}}}`)
	add("issuer-request-attestation", "request-attestation", "ilekun-signer", RequestAttestationClaims{SignerID: "ilekun", Assertion: issuerLocal, ServiceID: "inventory", Request: NewBinding("POST", "/mcp", "application/json", "idem-0001", body), JTI: "issuer-request-attestation-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	agentLocal := add("agent-local-session", "local-session", "agent-a-key", LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session-0001&<>", RuntimeID: "agent-runtime", IssuedAt: VectorTime - 10, ExpiresAt: VectorTime + 290})
	inboundBody := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"inventory__search","arguments":{"q":"a<b&c"}}}`)
	inbound := add("agent-inbound-attestation", "request-attestation", "host-key", RequestAttestationClaims{SignerID: "host-signer", Assertion: agentLocal, ServiceID: "ilekun", Request: NewBinding("POST", "/mcp", "application/json", "", inboundBody), JTI: "agent-inbound-attestation-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	add("relayed-attestation", "relayed-attestation", "ilekun-relay", RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "inventory", Inbound: inbound, Request: NewBinding("POST", "/mcp/", "application/json", "idem-0002", body), JTI: "relayed-attestation-0001", IssuedAt: VectorTime + 1, ExpiresAt: VectorTime + 31})
	// An agent's request_grant call relayed by Ilekun to the authority's own
	// MCP endpoint. The local session carries the approval channel.
	channelLocal := add("agent-local-session-channel", "local-session", "agent-a-key", LocalSessionClaims{AgentID: "agent-a", SessionID: "agent-a-session-0001&<>", RuntimeID: "agent-runtime", IssuedAt: VectorTime - 10, ExpiresAt: VectorTime + 290, ApprovalChannel: &Channel{Adapter: "ikat", Target: "room-0001"}})
	grantBody := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"nebartva__request_grant","arguments":{"purpose":"read","service":"inventory","type":"inventory.read","payload":{},"scope":"session","ttl_seconds":600}}}`)
	authorityInbound := add("agent-authority-inbound-attestation", "request-attestation", "host-key", RequestAttestationClaims{SignerID: "host-signer", Assertion: channelLocal, ServiceID: "ilekun", Request: NewBinding("POST", "/mcp", "application/json", "", grantBody), JTI: "agent-authority-inbound-0001", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30})
	authorityBody := []byte(`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"request_grant","arguments":{"purpose":"read","service":"inventory","type":"inventory.read","payload":{},"scope":"session","ttl_seconds":600}}}`)
	add("relayed-authority-attestation", "relayed-attestation", "ilekun-relay", RelayedAttestationClaims{RelayID: "ilekun", ServiceID: AuthorityServiceID, Inbound: authorityInbound, Request: NewBinding("POST", "/mcp", "application/json", "", authorityBody), JTI: "relayed-authority-attestation-0001", IssuedAt: VectorTime + 1, ExpiresAt: VectorTime + 31})
	return file
}

func vectorFileName(algorithm string) string {
	for _, set := range vectorSets {
		if set.algorithm == algorithm {
			return set.file
		}
	}
	return ""
}

func readVectorFile(name string) (vectorFile, error) {
	var file vectorFile
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		return file, err
	}
	err = json.Unmarshal(data, &file)
	return file, err
}

// signedInput is the header and payload of a compact token.
func signedInput(token string) string {
	index := strings.LastIndex(token, ".")
	if index < 0 {
		return ""
	}
	return token[:index]
}

// verifyToken checks a compact token's signature with the algorithm its
// header names, which must match the key type.
func verifyToken(publicKey crypto.PublicKey, token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	signature, signatureErr := base64.RawURLEncoding.DecodeString(parts[2])
	var header struct {
		Algorithm string `json:"alg"`
	}
	if err != nil || signatureErr != nil || json.Unmarshal(headerBytes, &header) != nil {
		return false
	}
	input := []byte(parts[0] + "." + parts[1])
	switch key := publicKey.(type) {
	case *mldsa.PublicKey:
		return header.Algorithm == AlgorithmMLDSA65 && mldsa.Verify(key, input, signature, nil) == nil
	case ed25519.PublicKey:
		return header.Algorithm == algorithmEdDSA && ed25519.Verify(key, input, signature)
	}
	return false
}

func mintVector(kind string, key crypto.Signer, claims any) (string, error) {
	switch kind {
	case "local-session":
		return LocalSession(key, claims.(LocalSessionClaims))
	case "approval-session":
		return ApprovalSession(key, claims.(ApprovalSessionClaims))
	case "agent-session":
		return AgentSession(key, claims.(AgentSessionClaims))
	case "request-attestation":
		return RequestAttestation(key, claims.(RequestAttestationClaims))
	case "relayed-attestation":
		return RelayedAttestation(key, claims.(RelayedAttestationClaims))
	}
	return "", ErrInvalid
}

// TestVectorsAreCurrent rebuilds every vector and requires the committed
// files to match byte for byte. A committed ML-DSA-65 token is kept when it
// still signs the rebuilt header and payload. Run with -update to rewrite.
func TestVectorsAreCurrent(t *testing.T) {
	for _, set := range vectorSets {
		t.Run(set.file, func(t *testing.T) {
			built := buildVectors(t, set.algorithm)
			encoded, err := json.MarshalIndent(built, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			encoded = append(encoded, '\n')
			path := filepath.Join("testdata", set.file)
			if *update {
				if err := os.WriteFile(path, encoded, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			committed, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(committed, encoded) {
				t.Fatalf("testdata/%s is stale; run go test ./pkg/nebartvamint -run TestVectorsAreCurrent -update", set.file)
			}
		})
	}
}

// TestVectorsMintFromFile mints every vector from the committed seeds and
// claims alone, as a consumer that copies the file would.
func TestVectorsMintFromFile(t *testing.T) {
	for _, set := range vectorSets {
		t.Run(set.file, func(t *testing.T) { testVectorsMintFromFile(t, set.file, set.algorithm) })
	}
}

func testVectorsMintFromFile(t *testing.T, name, algorithm string) {
	file, err := readVectorFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 10 {
		t.Fatalf("vectors=%d", len(file.Vectors))
	}
	for _, item := range file.Vectors {
		t.Run(item.Name, func(t *testing.T) {
			seed, err := base64.RawURLEncoding.DecodeString(file.Seeds[item.Key])
			if err != nil || len(seed) != 32 {
				t.Fatal("bad seed")
			}
			key := keyFromSeed(algorithm, seed)
			if PublicKey(key.Public()) != file.PublicKeys[item.Key] || KeyID(key.Public()) != file.KeyIDs[item.Key] {
				t.Fatal("public key or kid differs")
			}
			var claims any
			switch item.Kind {
			case "local-session":
				claims = decodeVectorClaims[LocalSessionClaims](t, item.Claims)
			case "approval-session":
				claims = decodeVectorClaims[ApprovalSessionClaims](t, item.Claims)
			case "agent-session":
				claims = decodeVectorClaims[AgentSessionClaims](t, item.Claims)
			case "request-attestation":
				claims = decodeVectorClaims[RequestAttestationClaims](t, item.Claims)
			case "relayed-attestation":
				claims = decodeVectorClaims[RelayedAttestationClaims](t, item.Claims)
			}
			token, err := mintVector(item.Kind, key, claims)
			if err != nil || signedInput(token) != signedInput(item.Token) || !verifyToken(key.Public(), token) || !verifyToken(key.Public(), item.Token) {
				t.Fatalf("minted token differs: %v", err)
			}
			if algorithm == algorithmEdDSA && token != item.Token {
				t.Fatal("Ed25519 token differs")
			}
			parts := strings.Split(token, ".")
			payload, err := base64.RawURLEncoding.DecodeString(parts[1])
			var recorded bytes.Buffer
			if err != nil || json.Compact(&recorded, item.Claims) != nil || !bytes.Equal(payload, recorded.Bytes()) {
				t.Fatalf("payload differs from claims: %s", payload)
			}
		})
	}
}

func decodeVectorClaims[T any](t *testing.T, raw json.RawMessage) T {
	t.Helper()
	var claims T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func TestMintRejectsInvalidClaims(t *testing.T) {
	key := vectorKey(AlgorithmMLDSA65, "ilekun-issuer")
	good := LocalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "session", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 60}
	if _, err := LocalSession(key, good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*LocalSessionClaims){
		"agent uppercase":   func(c *LocalSessionClaims) { c.AgentID = "Agent-a" },
		"issued suffix":     func(c *LocalSessionClaims) { c.AgentID = "ilekun.Claude" },
		"two dots":          func(c *LocalSessionClaims) { c.AgentID = "ilekun.a.b" },
		"empty session":     func(c *LocalSessionClaims) { c.SessionID = "" },
		"runtime":           func(c *LocalSessionClaims) { c.RuntimeID = "" },
		"too long":          func(c *LocalSessionClaims) { c.ExpiresAt = c.IssuedAt + 601 },
		"expiry before iat": func(c *LocalSessionClaims) { c.ExpiresAt = c.IssuedAt },
		"wrong audience":    func(c *LocalSessionClaims) { c.Audience = ApprovalSessionAudience },
	} {
		claims := good
		mutate(&claims)
		if _, err := LocalSession(key, claims); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	approval := ApprovalSessionClaims{AgentID: "ilekun.dev-laptop", SessionID: "session", RuntimeID: "ilekun", IssuedAt: VectorTime, ExpiresAt: VectorTime + 60}
	for _, channel := range []Channel{{Adapter: "operator", Target: "chat"}, {Adapter: "slack", Target: "x"}, {Adapter: "ikat"}, {Adapter: "webhook"}, {Adapter: "webhook", Target: "Pager"}} {
		approval.ApprovalChannel = &channel
		if _, err := ApprovalSession(key, approval); err == nil {
			t.Fatalf("channel %+v accepted", channel)
		}
		local := good
		local.ApprovalChannel = &channel
		if _, err := LocalSession(key, local); err == nil {
			t.Fatalf("local session channel %+v accepted", channel)
		}
	}
	for _, channel := range []Channel{OperatorChannel, {Adapter: "ikat", Target: "room"}, WebhookChannel("pager")} {
		local := good
		local.ApprovalChannel = &channel
		if _, err := LocalSession(key, local); err != nil {
			t.Fatalf("local session channel %+v rejected", channel)
		}
	}
	binding := NewBinding("POST", "/mcp", "application/json", "", []byte("{}"))
	attestation := RequestAttestationClaims{SignerID: "ilekun", Assertion: "a.b.c", ServiceID: "inventory", Request: binding, JTI: "jti-with-at-least-22-chars", IssuedAt: VectorTime, ExpiresAt: VectorTime + 61}
	if _, err := RequestAttestation(key, attestation); err == nil {
		t.Fatal("61 second attestation accepted")
	}
	attestation.ExpiresAt = VectorTime + 60
	attestation.Request.IdempotencyKey = "mismatch"
	if _, err := RequestAttestation(key, attestation); err == nil {
		t.Fatal("idempotency key without header accepted")
	}
	relayed := RelayedAttestationClaims{RelayID: "ilekun", ServiceID: "inventory", Inbound: strings.Repeat("a", MaximumCompactBytes+1), Request: binding, JTI: "jti-with-at-least-22-chars", IssuedAt: VectorTime, ExpiresAt: VectorTime + 30}
	if _, err := RelayedAttestation(key, relayed); err == nil {
		t.Fatal("oversized inbound accepted")
	}
	if _, err := AgentSession(ed25519.PrivateKey{1}, AgentSessionClaims{AgentID: "agent-a", SessionID: "s", IssuedAt: 1}); err == nil {
		t.Fatal("short key accepted")
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AgentSession(other, AgentSessionClaims{AgentID: "agent-a", SessionID: "s", IssuedAt: 1}); err == nil {
		t.Fatal("ML-DSA-44 key accepted")
	}
}

// TestMLDSAHeaders pins the ML-DSA-65 headers and the kid derivation.
func TestMLDSAHeaders(t *testing.T) {
	key := vectorKey(AlgorithmMLDSA65, "agent-a-key")
	public := key.Public().(*mldsa.PublicKey)
	if encoded := PublicKey(public); len(encoded) != 2603 {
		t.Fatalf("public key length %d", len(encoded))
	}
	digest := sha256.Sum256(public.Bytes())
	if KeyID(public) != "sha256:"+base64.RawURLEncoding.EncodeToString(digest[:]) {
		t.Fatal("kid is not the SHA-256 of the raw key")
	}
	legacy, err := AgentSession(key, AgentSessionClaims{AgentID: "agent-a", SessionID: "s", IssuedAt: VectorTime})
	if err != nil || !strings.HasPrefix(legacy, base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-65"}`))+".") || !verifyToken(public, legacy) {
		t.Fatalf("agent session header: %v", err)
	}
	local, err := LocalSession(key, LocalSessionClaims{AgentID: "agent-a", SessionID: "s", RuntimeID: "agent-runtime", IssuedAt: VectorTime, ExpiresAt: VectorTime + 60})
	header, _ := base64.RawURLEncoding.DecodeString(strings.Split(local, ".")[0])
	if err != nil || string(header) != `{"alg":"ML-DSA-65","kid":"`+KeyID(public)+`","typ":"nebartva-local-session+jws"}` {
		t.Fatalf("local session header %s: %v", header, err)
	}
	// A token never verifies under the other algorithm's key.
	if verifyToken(vectorKey(algorithmEdDSA, "agent-a-key").Public(), local) {
		t.Fatal("ML-DSA-65 token verified with an Ed25519 key")
	}
}
