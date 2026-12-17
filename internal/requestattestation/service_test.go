package requestattestation

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

type staticServiceIdentities map[string]ServiceIdentity

func (s staticServiceIdentities) LookupServiceIdentity(id string) (ServiceIdentity, bool) {
	p, ok := s[id]
	return p, ok
}

// pythonVector is a service attestation signed in Python (ML-DSA-65,
// deterministic signing) with the test seed bytes 1..32, at iat 1765000000. It pins cross-language interop: header and payload
// canonical JSON, key ID, and the ML-DSA-65 signature.
type pythonVector struct {
	Token     string `json:"token"`
	PublicKey string `json:"public_key"`
	KeyID     string `json:"key_id"`
	Body      string `json:"body"`
}

func loadPythonVector(t *testing.T) (pythonVector, *mldsa.PublicKey) {
	t.Helper()
	data, err := os.ReadFile("testdata/service_attestation_python.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector pythonVector
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	key, err := ParseServicePublicKey(vector.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return vector, key
}

func TestVerifiesServiceAttestationSignedByPython(t *testing.T) {
	vector, key := loadPythonVector(t)
	if got := ServiceKeyID(key); got != vector.KeyID {
		t.Fatalf("key ID %s, Python computed %s", got, vector.KeyID)
	}
	registry := staticServiceIdentities{"service.notes": {Enabled: true, Keys: map[string]*mldsa.PublicKey{vector.KeyID: key}}}
	now := time.Unix(1765000010, 0)
	verified, err := VerifyServiceAttestation(vector.Token, registry, "notifier", now, 5*time.Second)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !verified.Service || verified.Principal.AgentID != "service.notes" || verified.Principal.SessionID != "service:notes" || verified.Principal.RuntimeID != ServiceRuntimeID || verified.ReplaySignerID() != "service:notes" || verified.KeyID != vector.KeyID {
		t.Fatalf("unexpected verified request: %+v", verified.Principal)
	}
	header := http.Header{}
	header.Set("Content-Type", "application/json")
	observed, err := NewBinding("POST", "/mcp?x=1&y=<2>", header, []byte(vector.Body), "")
	if err != nil {
		t.Fatal(err)
	}
	if !EqualBinding(verified.Binding(), observed) {
		t.Fatalf("binding %+v does not match observed %+v", verified.Binding(), observed)
	}
}

func TestRefusesServiceAttestationsThatDoNotVerify(t *testing.T) {
	vector, key := loadPythonVector(t)
	enabled := staticServiceIdentities{"service.notes": {Enabled: true, Keys: map[string]*mldsa.PublicKey{vector.KeyID: key}}}
	now := time.Unix(1765000010, 0)
	parts := strings.Split(vector.Token, ".")
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	signature[0] ^= 1
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	otherPublic := other.PublicKey()
	cases := map[string]struct {
		token    string
		registry ServiceIdentityRegistry
		audience string
		now      time.Time
	}{
		"unregistered principal": {vector.Token, staticServiceIdentities{}, "notifier", now},
		"disabled principal":     {vector.Token, staticServiceIdentities{"service.notes": {Enabled: false, Keys: map[string]*mldsa.PublicKey{vector.KeyID: key}}}, "notifier", now},
		"removed key":            {vector.Token, staticServiceIdentities{"service.notes": {Enabled: true, Keys: map[string]*mldsa.PublicKey{}}}, "notifier", now},
		"wrong key under kid":    {vector.Token, staticServiceIdentities{"service.notes": {Enabled: true, Keys: map[string]*mldsa.PublicKey{vector.KeyID: otherPublic}}}, "notifier", now},
		"other audience":         {vector.Token, enabled, "nebartva", now},
		"expired":                {vector.Token, enabled, "notifier", time.Unix(1765000030, 0)},
		"issued in the future":   {vector.Token, enabled, "notifier", time.Unix(1764999990, 0)},
		"tampered signature":     {parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(signature), enabled, "notifier", now},
		"zero clock":             {vector.Token, enabled, "notifier", time.Time{}},
	}
	for name, test := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyServiceAttestation(test.token, test.registry, test.audience, test.now, 5*time.Second); err == nil {
				t.Fatal("verified")
			}
		})
	}
}

func TestServiceAttestationsAreNotRequestAttestations(t *testing.T) {
	vector, _ := loadPythonVector(t)
	if _, _, _, _, err := decode(vector.Token, AttestationType, MaximumCompactBytes); err == nil {
		t.Fatal("an ML-DSA service attestation decoded as an EdDSA request attestation")
	}
	if typ, err := TokenType(vector.Token); err != nil || typ != ServiceAttestationType {
		t.Fatalf("TokenType = %q, %v", typ, err)
	}
}

func TestServiceIdentityNames(t *testing.T) {
	for id, want := range map[string]bool{"service.notes": true, "service.a-1": true, "service.": false, "service.Notes": false, "service.a_b": false, "notes": false, "services.notes": false, "service.a.b": false} {
		if _, ok := ServiceIdentityName(id); ok != want {
			t.Errorf("%q: got %v", id, ok)
		}
	}
}
