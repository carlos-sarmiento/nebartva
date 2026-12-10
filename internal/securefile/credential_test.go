package securefile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReadCredentialRejectsLinksAndOpenPermissions(t *testing.T) {
	directory := t.TempDir()
	credential := filepath.Join(directory, "credential")
	if err := os.WriteFile(credential, []byte("test-credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	value, err := ReadCredential(credential, 128)
	if err != nil || value != "test-credential" {
		t.Fatalf("value=%q err=%v", value, err)
	}
	if err := os.Chmod(credential, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredential(credential, 128); err == nil {
		t.Fatal("group-readable credential was accepted")
	}
	if err := os.Chmod(credential, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(directory, "symlink")
	if err := os.Symlink(credential, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredential(symlink, 128); err == nil {
		t.Fatal("credential symlink was accepted")
	}
	hardlink := filepath.Join(directory, "hardlink")
	if err := os.Link(credential, hardlink); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadCredential(credential, 128); err == nil {
		t.Fatal("multiply-linked credential was accepted")
	}
}
