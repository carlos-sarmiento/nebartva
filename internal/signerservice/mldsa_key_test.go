package signerservice

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/carlos-sarmiento/nebartva/internal/requestattestation"
	"github.com/carlos-sarmiento/nebartva/internal/signingkey"
)

// TestLoadMLDSA65PrivateKey loads an ML-DSA-65 PKCS #8 key, the key type
// every new signer uses.
func TestLoadMLDSA65PrivateKey(t *testing.T) {
	key, err := signingkey.GenerateMLDSA65()
	if err != nil {
		t.Fatal(err)
	}
	data, err := signingkey.MarshalPrivateKeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, keyID, err := LoadPrivateKey(path)
	if err != nil || !key.Equal(loaded) || keyID != requestattestation.KeyID(key.PublicKey()) || signingkey.SignerAlgorithm(loaded) != signingkey.AlgorithmMLDSA65 {
		t.Fatalf("ML-DSA-65 key rejected: %v", err)
	}
	inline, inlineID, err := LoadConfiguredPrivateKey(&Config{PrivateKeyPEM: Secret(data)})
	if err != nil || !key.Equal(inline) || inlineID != keyID {
		t.Fatalf("inline ML-DSA-65 key rejected: %v", err)
	}
}
