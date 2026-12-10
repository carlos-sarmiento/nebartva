package filetransfers

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The embedded schemas are byte-for-byte copies of the contract schemas.
func TestEmbeddedSchemasMatchContracts(t *testing.T) {
	for _, name := range []string{"descriptor.schema.json", "common.schema.json"} {
		contract, err := os.ReadFile(filepath.Join("..", "..", "contracts", "file-transfers", name))
		if err != nil {
			t.Skip("the contract schemas live in the Nebartva repository, not the module zip")
		}
		embedded, err := schemas.ReadFile("schemas/" + name)
		if err != nil || !bytes.Equal(contract, embedded) {
			t.Fatalf("schemas/%s differs from contracts/file-transfers/%s", name, name)
		}
	}
}
