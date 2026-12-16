package main

import (
	"bytes"
	"crypto"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/identity"
	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/securefile"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

type agents map[string][]crypto.PublicKey

func (a agents) LookupAgent(id string) (identity.Agent, bool) {
	keys, ok := a[id]
	return identity.Agent{Enabled: true, Keys: keys}, ok
}

func (a agents) LookupAgentKeys(id string) (bool, []crypto.PublicKey, bool) {
	keys, ok := a[id]
	return true, keys, ok
}

func (a agents) LookupPrincipalIssuer(string) ([]crypto.PublicKey, string, bool, bool) {
	return nil, "", false, false
}

// TestKeygenSessionVerify generates a key, writes a session and verifies
// every file with Nebartva's real verifiers.
func TestKeygenSessionVerify(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "agent-key.pem")
	var out bytes.Buffer
	if err := run(t.Context(), []string{"keygen", "-out", keyPath}, &out, &out); err != nil {
		t.Fatal(err)
	}
	encoded := strings.TrimSpace(out.String())
	public, err := signingkey.Parse(encoded)
	if err != nil || signingkey.Algorithm(public) != signingkey.AlgorithmMLDSA65 {
		t.Fatalf("keygen printed %d chars: %v", len(encoded), err)
	}
	if info, err := os.Stat(keyPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v", err)
	}
	if err := run(t.Context(), []string{"keygen", "-out", keyPath}, &out, &out); err == nil {
		t.Fatal("keygen overwrote an existing key")
	}
	out.Reset()
	if err := run(t.Context(), []string{"pubkey", "-key", keyPath}, &out, &out); err != nil || strings.TrimSpace(out.String()) != encoded {
		t.Fatalf("pubkey: %v", err)
	}

	sessionDir := filepath.Join(directory, "session")
	out.Reset()
	if err := run(t.Context(), []string{"session", "-key", keyPath, "-agent", "example-agent", "-runtime", "local-runtime", "-dir", sessionDir, "-session", "session-a", "-once"}, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "NEBARTVA_SESSION_ASSERTION_FILE=") {
		t.Fatalf("session output %q", out.String())
	}
	read := func(name string) string {
		value, err := securefile.ReadCredential(filepath.Join(sessionDir, name), 16*1024)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return value
	}
	registry := agents{"example-agent": {public}}
	now := time.Now()
	verifier := identity.Verifier{Registry: registry, FingerprintKey: []byte(strings.Repeat("k", 32)), MaxAge: time.Hour, FutureSkew: 30 * time.Second, Now: func() time.Time { return now }}
	if _, err := verifier.Verify(read(SessionTokenFile)); err != nil {
		t.Fatalf("session token: %v", err)
	}
	claims, _, err := requestattestation.VerifyLocalAssertion(read(SessionAssertionFile), registry, now, 5*time.Second)
	if err != nil || claims.SessionID != "session-a" || claims.RuntimeID != "local-runtime" || claims.ApprovalChannel == nil || claims.ApprovalChannel.Adapter != "operator" {
		t.Fatalf("session assertion: %v", err)
	}
	if _, _, err := requestattestation.VerifyApprovalProof(read(ApprovalAssertion), registry, now, 5*time.Second); err != nil {
		t.Fatalf("approval assertion: %v", err)
	}
}

func TestSessionRejectsBadInput(t *testing.T) {
	directory := t.TempDir()
	keyPath := filepath.Join(directory, "agent-key.pem")
	var out bytes.Buffer
	if err := run(t.Context(), []string{"keygen", "-out", keyPath}, &out, &out); err != nil {
		t.Fatal(err)
	}
	base := []string{"session", "-key", keyPath, "-agent", "example-agent", "-runtime", "local-runtime", "-dir", filepath.Join(directory, "s"), "-once"}
	for name, extra := range map[string][]string{
		"bad channel":   {"-channel", "email"},
		"short refresh": {"-refresh", "1s"},
		"long refresh":  {"-refresh", "10m"},
		"bad agent":     {"-agent", "Bad Agent"},
	} {
		if err := run(t.Context(), append(append([]string{}, base...), extra...), &out, &out); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := run(t.Context(), base, &out, &out); err == nil {
		t.Fatal("group-readable key accepted")
	}
}
