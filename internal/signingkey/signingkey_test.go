package signingkey

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
)

func mlKey(t *testing.T, label string) *mldsa.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("signingkey test " + label))
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func legacyKey(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("signingkey legacy test " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func TestParseAndEncode(t *testing.T) {
	key := mlKey(t, "a")
	encoded, ok := Encode(key.Public())
	if !ok || len(encoded) != MLDSA65EncodedLength {
		t.Fatalf("encoded length %d", len(encoded))
	}
	parsed, err := Parse(encoded)
	if err != nil || Algorithm(parsed) != AlgorithmMLDSA65 || !Equal(parsed, key.Public()) {
		t.Fatalf("parse: %v", err)
	}
	digest := sha256.Sum256(key.PublicKey().Bytes())
	if KeyID(parsed) != "sha256:"+base64.RawURLEncoding.EncodeToString(digest[:]) {
		t.Fatal("kid is not the SHA-256 of the raw key")
	}
	legacy, ok := Encode(legacyKey("a").Public())
	if !ok || len(legacy) != 43 {
		t.Fatal("legacy encode")
	}
	if parsed, err := Parse(legacy); err != nil || Algorithm(parsed) != AlgorithmEdDSA {
		t.Fatalf("legacy parse: %v", err)
	}
	other, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"empty":         "",
		"padded":        legacy + "=",
		"std alphabet":  strings.ReplaceAll(strings.ReplaceAll(encoded, "-", "+"), "_", "/"),
		"short":         encoded[:len(encoded)-1],
		"31 bytes":      base64.RawURLEncoding.EncodeToString(make([]byte, 31)),
		"ML-DSA-44 key": base64.RawURLEncoding.EncodeToString(other.PublicKey().Bytes()),
	} {
		if Valid(value) {
			t.Fatalf("%s accepted", name)
		}
	}
	if _, ok := Encode(other.PublicKey()); ok || KeyID(other.PublicKey()) != "" || Algorithm(other.PublicKey()) != "" {
		t.Fatal("ML-DSA-44 key treated as supported")
	}
}

func TestSignVerifyAndAlgorithmBinding(t *testing.T) {
	input := []byte("header.payload")
	key := mlKey(t, "b")
	signature, err := Sign(key, input)
	if err != nil || len(signature) != MLDSA65SignatureSize {
		t.Fatalf("sign: %v", err)
	}
	if !Verify(key.Public(), AlgorithmMLDSA65, input, signature) {
		t.Fatal("ML-DSA-65 signature rejected")
	}
	if Verify(key.Public(), AlgorithmEdDSA, input, signature) || Verify(key.Public(), "", input, signature) || Verify(key.Public(), "none", input, signature) {
		t.Fatal("ML-DSA-65 key verified under another alg")
	}
	if Verify(mlKey(t, "c").Public(), AlgorithmMLDSA65, input, signature) || Verify(key.Public(), AlgorithmMLDSA65, []byte("other"), signature) {
		t.Fatal("wrong key or input accepted")
	}
	legacy := legacyKey("b")
	legacySignature, err := Sign(legacy, input)
	if err != nil || !Verify(legacy.Public(), AlgorithmEdDSA, input, legacySignature) {
		t.Fatalf("legacy sign: %v", err)
	}
	if Verify(legacy.Public(), AlgorithmMLDSA65, input, legacySignature) || Verify(legacy.Public(), AlgorithmMLDSA65, input, signature) || Verify(key.Public(), AlgorithmMLDSA65, input, legacySignature) {
		t.Fatal("cross-algorithm signature accepted")
	}
	if SignerKeyID(key) != KeyID(key.Public()) || SignerAlgorithm(legacy) != AlgorithmEdDSA {
		t.Fatal("signer metadata")
	}
}

func TestPrivateKeyPEM(t *testing.T) {
	key := mlKey(t, "d")
	data, err := MarshalPrivateKeyPEM(key)
	if err != nil || !strings.HasPrefix(string(data), "-----BEGIN PRIVATE KEY-----") {
		t.Fatalf("marshal: %v", err)
	}
	parsed, err := ParsePrivateKeyPEM(data)
	if err != nil || SignerAlgorithm(parsed) != AlgorithmMLDSA65 || !key.Equal(parsed) {
		t.Fatalf("parse: %v", err)
	}
	if _, err := ParsePrivateKeyPEM(append(append([]byte{}, data...), data...)); err == nil {
		t.Fatal("two PEM blocks accepted")
	}
	if _, err := ParsePrivateKeyPEM([]byte("not pem")); err == nil {
		t.Fatal("garbage accepted")
	}
}
