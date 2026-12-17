package requestattestation

import (
	"crypto"
	"crypto/ed25519"
	"testing"
	"time"
)

func TestSigningKeysProofOnlyAuthenticatesExactRead(t *testing.T) {
	public, private, _ := ed25519.GenerateKey(nil)
	otherPublic, _, _ := ed25519.GenerateKey(nil)
	now := time.Unix(1788100000, 0)
	origin := "https://authority.example"
	path := "/v1/signing-keys/agent-a"
	registry := testSigners{"local": {Enabled: true, Keys: map[string]crypto.PublicKey{KeyID(public): public}}}
	proof, err := SignSigningKeysProof(private, "local", origin, path, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, origin, path string
		now                time.Time
		registry           testSigners
		valid              bool
	}{
		{"valid", origin, path, now, registry, true},
		{"same bounded read", origin, path, now.Add(time.Second), registry, true},
		{"wrong origin", "https://other.example", path, now, registry, false},
		{"wrong path", origin, "/v1/signing-keys/agent-b", now, registry, false},
		{"extra query", origin, path + "?x=1", now, registry, false},
		{"expired", origin, path, now.Add(30 * time.Second), registry, false},
		{"future", origin, path, now.Add(-time.Minute), registry, false},
		{"unknown signer", origin, path, now, testSigners{}, false},
		{"disabled", origin, path, now, testSigners{"local": {Enabled: false, Keys: map[string]crypto.PublicKey{KeyID(public): public}}}, false},
		{"wrong key", origin, path, now, testSigners{"local": {Enabled: true, Keys: map[string]crypto.PublicKey{KeyID(public): otherPublic}}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := VerifySigningKeysProof(proof, tc.registry, tc.origin, tc.path, tc.now, 5*time.Second)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v err=%v", tc.valid, err)
			}
		})
	}
	for _, mutate := range []func(*SigningKeysProof){
		func(c *SigningKeysProof) { c.Method = "POST" },
		func(c *SigningKeysProof) { c.ExpiresAt = c.IssuedAt + 31 },
		func(c *SigningKeysProof) { c.ExpiresAt = c.IssuedAt },
	} {
		claims := SigningKeysProof{SignerID: "local", Audience: origin, Method: "GET", PathQuery: path, IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 30}
		mutate(&claims)
		token, err := sign(private, KeyID(public), signingKeysProofType, claims)
		if err != nil {
			t.Fatal(err)
		}
		if VerifySigningKeysProof(token, registry, origin, path, now, 5*time.Second) == nil {
			t.Fatal("invalid proof accepted")
		}
	}
	token, err := sign(private, KeyID(public), AttestationType, SigningKeysProof{SignerID: "local", Audience: origin, Method: "GET", PathQuery: path, IssuedAt: now.Unix(), ExpiresAt: now.Unix() + 30})
	if err != nil {
		t.Fatal(err)
	}
	if VerifySigningKeysProof(token, registry, origin, path, now, 5*time.Second) == nil {
		t.Fatal("wrong token purpose accepted")
	}
}
