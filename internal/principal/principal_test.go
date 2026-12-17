package principal

import (
	"crypto"
	"crypto/ed25519"
	"strings"
	"testing"
)

func TestMatchResolvesOnlyTheOwningIssuer(t *testing.T) {
	key := make(ed25519.PublicKey, ed25519.PublicKeySize)
	issuers := Issuers{{ID: "ilekun", Enabled: true, Prefix: "ilekun.", RuntimeID: "ilekun", Keys: []crypto.PublicKey{key}}, {ID: "off", Enabled: false, Prefix: "off.", RuntimeID: "off", Keys: []crypto.PublicKey{key}}}
	for agentID, want := range map[string][2]bool{
		"ilekun.claude":                     {true, true},
		"ilekun." + strings.Repeat("a", 64): {true, true},
		"ilekun." + strings.Repeat("a", 65): {true, false},
		"ilekun.":                           {true, false},
		"ilekun.Claude":                     {true, false},
		"ilekun.a.b":                        {true, false},
		"off.claude":                        {true, false},
		"other.claude":                      {false, false},
		"ilekun":                            {false, false},
		"agent-a":                           {false, false},
	} {
		issuer, matched, ok := issuers.Match(agentID)
		if matched != want[0] || ok != want[1] || (matched && !strings.HasPrefix(agentID, issuer.Prefix)) {
			t.Fatalf("Match(%q) = %v, %v", agentID, matched, ok)
		}
	}
	if _, _, ok := (Issuers{{ID: "empty", Enabled: true, Prefix: "empty."}}).Match("empty.a"); ok {
		t.Fatal("issuer without keys may sign")
	}
}

func TestShapes(t *testing.T) {
	for prefix, valid := range map[string]bool{"ilekun.": true, "a.": true, "ilekun": false, ".": false, "-x.": false, "a.b.": false, strings.Repeat("a", 63) + ".": true, strings.Repeat("a", 64) + ".": false} {
		if ValidPrefix(prefix) != valid {
			t.Fatalf("ValidPrefix(%q) != %v", prefix, valid)
		}
	}
	for agentID, issued := range map[string]bool{"ilekun.claude": true, "agent-a": false, "other.x": true, "a.b.c": false, "ilekun.": false} {
		if IsIssued(agentID) != issued {
			t.Fatalf("IsIssued(%q) != %v", agentID, issued)
		}
	}
}
