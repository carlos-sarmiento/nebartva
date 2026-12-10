package filetransfers

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
)

func fixture(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile("../../contracts/file-transfers/fixtures/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, out); err != nil {
		t.Fatal(err)
	}
}
func TestDigestConformance(t *testing.T) {
	var f struct {
		Cases []struct {
			Name  string
			Value any
			Valid bool
		}
	}
	fixture(t, "digests", &f)
	if len(f.Cases) == 0 {
		t.Fatal("missing digest fixtures")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			value, isString := c.Value.(string)
			if got := isString && ValidateDigest(value) == nil; got != c.Valid {
				t.Fatalf("valid=%v, want %v", got, c.Valid)
			}
		})
	}
}
func TestSchemaConformance(t *testing.T) {
	var f struct {
		Cases []struct {
			Name   string
			Schema string
			Valid  bool
			Value  json.RawMessage
		}
	}
	fixture(t, "schemas", &f)
	if len(f.Cases) == 0 {
		t.Fatal("missing schema fixtures")
	}
	for _, c := range f.Cases {
		t.Run(c.Schema+"/"+c.Name, func(t *testing.T) {
			if got := ValidateWire(c.Schema, c.Value) == nil; got != c.Valid {
				t.Fatalf("valid=%v, want %v: %s", got, c.Valid, c.Value)
			}
		})
	}
}

// patternReader recreates synthetic shared binary bytes without storing files.
type patternReader struct{ index int64 }

func (r *patternReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(r.index)
		r.index++
	}
	return len(p), nil
}
func TestBinaryConformance(t *testing.T) {
	var f struct {
		Generator struct{ Seed int64 }
		Files     []struct {
			SizeBytes int64 `json:"size_bytes"`
			SHA256    string
			Chunks    []struct {
				Index     int64
				SizeBytes int64 `json:"size_bytes"`
				SHA256    string
			}
		}
	}
	fixture(t, "manifest", &f)
	if len(f.Files) != 5 {
		t.Fatal("binary boundary fixtures absent")
	}
	for _, file := range f.Files {
		reader := &patternReader{index: f.Generator.Seed}
		hash := sha256.New()
		if _, err := io.CopyN(hash, reader, file.SizeBytes); err != nil {
			t.Fatal(err)
		}
		if base64.RawURLEncoding.EncodeToString(hash.Sum(nil)) != file.SHA256 {
			t.Fatalf("whole digest mismatch size=%d", file.SizeBytes)
		}
		for _, chunk := range file.Chunks {
			reader := &patternReader{index: f.Generator.Seed + chunk.Index*ChunkSize}
			hash := sha256.New()
			_, err := io.CopyN(hash, reader, chunk.SizeBytes)
			if err != nil {
				t.Fatal(err)
			}
			if base64.RawURLEncoding.EncodeToString(hash.Sum(nil)) != chunk.SHA256 {
				t.Fatalf("chunk digest mismatch size=%d index=%d", file.SizeBytes, chunk.Index)
			}
		}
	}
}
func TestRouteBoundaryAndReadOnly(t *testing.T) {
	path := "/mcp/transfers/01234567-89ab-cdef-0123-456789abcdef/content"
	for _, bad := range []string{path + "?", path + "?length=1&offset=0", path + "?offset=00&length=1", path + "?offset=0&length=0", path + "?offset=0&length=1&extra=x", strings.Replace(path, "content", "%63ontent", 1), "/" + path, path + "/", path + "#fragment"} {
		if _, err := ParseRoute("GET", bad); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	s := SignRequest{Server: "docsread", Method: "PUT", PathQuery: path, ContentType: ContentType, BodySHA256: Digest([]byte("x"))}
	if s.Validate("read") == nil {
		t.Fatal("read registration signed upload")
	}
	if s.Validate("read_write") != nil {
		t.Fatal("full registration rejected upload")
	}
	s.Method = "GET"
	if s.Validate("read") == nil {
		t.Fatal("GET signed nonempty digest")
	}
	s.BodySHA256 = Digest(nil)
	if s.Validate("read") != nil {
		t.Fatal("GET empty rejected")
	}
	r, err := ParseRoute("GET", path+"?offset=8&length=3")
	if err != nil {
		t.Fatal(err)
	}
	if r.ValidateInterval(10) == nil {
		t.Fatal("oversized interval accepted")
	}
}
func TestStrictJSON(t *testing.T) {
	for _, data := range []string{`{"transfer_id":"a","transfer_id":"b"}`, `{"transfer_id":"a","extra":true}`, `{} {}`, `null`} {
		var x struct {
			TransferID string `json:"transfer_id"`
		}
		err := DecodeStrict([]byte(data), &x)
		if data == "null" {
			err = ValidateWire("lifecycle-input", []byte(data))
		}
		if err == nil {
			t.Errorf("accepted %s", data)
		}
	}
	var x any
	if DecodeStrict(bytes.Repeat([]byte(" "), 1024*1024+1), &x) == nil {
		t.Fatal("unbounded JSON")
	}
}
