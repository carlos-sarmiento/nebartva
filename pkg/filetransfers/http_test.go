package filetransfers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func syntheticAttestation(digest string) string {
	raw, _ := json.Marshal(map[string]any{"request": map[string]string{"body_sha256": digest}})
	return "synthetic." + base64.RawURLEncoding.EncodeToString(raw) + ".synthetic"
}
func httpStore(t *testing.T) (*Store, Access, OperationBinding) {
	t.Helper()
	s, err := NewStore(StoreOptions{Directory: filepath.Join(t.TempDir(), "staging"), Origin: "https://files.example.test", ServiceID: "synthetic-files"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, Access{AgentID: "fixture", Session: "session", GrantDeadline: time.Now().Add(time.Hour)}, OperationBinding{Operation: "fixture", Context: json.RawMessage(`{}`), Authorization: json.RawMessage(`{"type":"synthetic"}`), MaxFileBytes: DefaultMaxFileBytes}
}

type observedBody struct {
	reads  int
	reader io.Reader
}

func (b *observedBody) Read(p []byte) (int, error) { b.reads++; return b.reader.Read(p) }
func (*observedBody) Close() error                 { return nil }

func TestHTTPContentTypeBelongsToService(t *testing.T) {
	for _, contentType := range []string{"image/jpeg", "text/plain; charset=utf-8", "service-defined", ""} {
		t.Run(contentType, func(t *testing.T) {
			s, access, operation := httpStore(t)
			body := []byte("photo bytes")
			d, err := s.ReserveUpload(access, operation, PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{}, Filename: "photo.jpg", MIMEType: "image/jpeg", SizeBytes: int64(len(body)), SHA256: Digest(body)})
			if err != nil {
				t.Fatal(err)
			}
			path := "/mcp/transfers/" + d.TransferID + "/content"
			request := func() *http.Request {
				r := httptest.NewRequest("PUT", path, bytes.NewReader(body))
				if contentType != "" {
					r.Header.Set("Content-Type", contentType)
				}
				r.Header.Set("Nebartva-Request", syntheticAttestation(Digest(body)))
				return r
			}
			calls := 0
			handler := HTTPHandler{Store: s, Access: "read_write", Authorize: func(_ context.Context, _ string, observed RequestBinding, _ *OperationBinding) (Access, error) {
				calls++
				value, present := observed.Headers["content-type"]
				if value != contentType || present != (contentType != "") {
					t.Fatalf("header changed: %#v", observed.Headers)
				}
				return access, nil
			}}
			// Ambiguous headers cannot be represented by a single signed value.
			r := request()
			r.Header["Content-Type"] = []string{"image/jpeg", "text/plain"}
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			if response.Code != 400 || calls != 0 {
				t.Fatal("ambiguous header reached authority")
			}
			// A service can reject its own content-type policy before reading bytes.
			policy := handler
			policy.Authorize = func(_ context.Context, _ string, observed RequestBinding, _ *OperationBinding) (Access, error) {
				if observed.Headers["content-type"] != contentType {
					t.Fatal("service did not receive observed content type")
				}
				return Access{}, failure("permission_denied")
			}
			r = request()
			source := &observedBody{reader: bytes.NewReader(body)}
			r.Body = source
			response = httptest.NewRecorder()
			policy.ServeHTTP(response, r)
			if response.Code != 403 || source.reads != 0 {
				t.Fatal("service policy rejection read upload bytes")
			}
			response = httptest.NewRecorder()
			handler.ServeHTTP(response, request())
			if response.Code != 200 || calls != 1 {
				t.Fatalf("upload status=%d calls=%d: %s", response.Code, calls, response.Body.String())
			}
			state, err := s.Status(access, d.TransferID)
			if err != nil || state.Status != "ready" || state.MIMEType != "image/jpeg" {
				t.Fatal("upload lost its reserved MIME type or did not become ready")
			}
		})
	}
}

func TestHTTPAuthorizationPrecedesBodyAndExistence(t *testing.T) {
	s, access, binding := httpStore(t)
	body := []byte("fixture-bytes")
	input := PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{}, Filename: "fixture.bin", MIMEType: ContentType, SizeBytes: int64(len(body)), SHA256: Digest(body)}
	d, err := s.ReserveUpload(access, binding, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, known := range []bool{true, false} {
		id := d.TransferID
		if !known {
			id = "00000000-0000-0000-0000-000000000000"
		}
		source := &observedBody{reader: bytes.NewReader(body)}
		req := httptest.NewRequest("PUT", "/mcp/transfers/"+id+"/content", nil)
		req.Body = source
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Type", ContentType)
		// The attestation's own digest claim is never consulted.
		req.Header.Set("Nebartva-Request", syntheticAttestation(Digest([]byte("forged"))))
		calls := 0
		handler := HTTPHandler{Store: s, Access: "read_write", Authorize: func(_ context.Context, _ string, observed RequestBinding, op *OperationBinding) (Access, error) {
			calls++
			// A known upload is authorized with its reservation digest before
			// any byte is read. An unknown ID has no trusted digest, so its
			// bounded body is buffered and its observed digest is submitted.
			if known && source.reads != 0 {
				t.Error("reserved upload body read before authorization")
			}
			if (op != nil) != known {
				t.Error("wrong requirement for transfer existence")
			}
			if observed.BodySHA256 != Digest(body) {
				t.Error("wrong observed digest")
			}
			return Access{}, failure("permission_denied")
		}}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		if response.Code != 403 || calls != 1 || (known && source.reads != 0) {
			t.Fatalf("known=%v status=%d calls=%d reads=%d", known, response.Code, calls, source.reads)
		}
	}
	state, err := s.Status(access, d.TransferID)
	if err != nil || state.Status != "reserved" {
		t.Fatal("denied request changed transfer state")
	}
}

// signingAuthority stands in for Nebartva's binding check: an attestation is
// an opaque token naming the digest the agent signed, and the authority
// refuses any observed binding whose digest differs from it.
type signingAuthority struct {
	access Access
	signed map[string]string
	calls  int
}

func (a *signingAuthority) sign(digest, forged string) string {
	// A well-formed three-part token whose payload claims the forged digest.
	token := strings.TrimSuffix(syntheticAttestation(forged), "synthetic") + strconv.Itoa(len(a.signed))
	a.signed[token] = digest
	return token
}
func (a *signingAuthority) authorize(_ context.Context, token string, observed RequestBinding, _ *OperationBinding) (Access, error) {
	a.calls++
	if signed, ok := a.signed[token]; !ok || signed != observed.BodySHA256 {
		return Access{}, failure("unauthenticated")
	}
	return a.access, nil
}

func TestHTTPAttestationDigestClaimHasNoEffect(t *testing.T) {
	s, access, binding := httpStore(t)
	authority := &signingAuthority{access: access, signed: map[string]string{}}
	handler := HTTPHandler{Store: s, Access: "read_write", Authorize: authority.authorize}
	send := func(method, path string, body []byte, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		req.Header.Set("Content-Type", ContentType)
		req.Header.Set("Nebartva-Request", token)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	status := func(id string) string {
		d, err := s.Status(access, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.Status
	}
	forged := Digest([]byte("attacker-chosen"))

	// Whole upload: the reservation digest binds the request, whatever the
	// attestation claims, and mismatched bytes are refused before any effect.
	small := []byte("whole-file")
	whole, err := s.ReserveUpload(access, binding, PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{}, Filename: "whole.bin", MIMEType: ContentType, SizeBytes: int64(len(small)), SHA256: Digest(small)})
	if err != nil {
		t.Fatal(err)
	}
	content := "/mcp/transfers/" + whole.TransferID + "/content"
	if response := send("PUT", content, small, authority.sign(forged, forged)); response.Code != 401 || status(whole.TransferID) != "reserved" {
		t.Fatalf("signature over a forged digest was accepted: %d", response.Code)
	}
	if response := send("PUT", content, []byte("other-file"), authority.sign(Digest(small), Digest([]byte("other-file")))); response.Code != 400 || status(whole.TransferID) != "reserved" {
		t.Fatalf("mismatched whole-file bytes status=%d", response.Code)
	}
	if response := send("PUT", content, small, authority.sign(Digest(small), forged)); response.Code != 200 || status(whole.TransferID) != "ready" {
		t.Fatalf("honest whole upload status=%d %s", response.Code, response.Body.String())
	}

	// Chunked upload: no chunk digest is reserved, so each chunk is bound to
	// the digest of the bytes received. prepare -> PUT chunks -> complete.
	data := bytes.Repeat([]byte("c"), int(ChunkSize)+5)
	data[0], data[len(data)-1] = 'a', 'z'
	chunked, err := s.ReserveUpload(access, binding, PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{}, Filename: "chunked.bin", MIMEType: ContentType, SizeBytes: int64(len(data)), SHA256: Digest(data)})
	if err != nil {
		t.Fatal(err)
	}
	prefix := "/mcp/transfers/" + chunked.TransferID
	first, last := data[:ChunkSize], data[ChunkSize:]
	tampered := append([]byte{'x'}, first[1:]...)
	before := authority.calls
	if response := send("PUT", prefix+"/chunks/0", tampered, authority.sign(Digest(first), Digest(tampered))); response.Code != 401 || authority.calls != before+1 {
		t.Fatalf("tampered chunk status=%d", response.Code)
	}
	if response := send("POST", prefix+"/complete", nil, authority.sign(Digest(nil), forged)); response.Code != 409 {
		t.Fatalf("refused chunk was recorded: complete status=%d", response.Code)
	}
	if response := send("PUT", prefix+"/chunks/0", first, authority.sign(Digest(first), forged)); response.Code != 200 {
		t.Fatalf("chunk 0 status=%d %s", response.Code, response.Body.String())
	}
	if response := send("PUT", prefix+"/chunks/1", last, authority.sign(Digest(last), forged)); response.Code != 200 {
		t.Fatalf("chunk 1 status=%d %s", response.Code, response.Body.String())
	}
	if response := send("POST", prefix+"/complete", nil, authority.sign(Digest(nil), forged)); response.Code != 200 || status(chunked.TransferID) != "ready" {
		t.Fatalf("complete status=%d %s", response.Code, response.Body.String())
	}

	// A body longer than one chunk is refused before the authority is asked.
	before = authority.calls
	if response := send("PUT", prefix+"/chunks/0", append(first, 'x'), authority.sign(Digest(append(first, 'x')), forged)); response.Code != 413 || authority.calls != before {
		t.Fatalf("oversized body status=%d calls=%d", response.Code, authority.calls-before)
	}
}

func TestHTTPBufferedBodiesAreBounded(t *testing.T) {
	s, access, _ := httpStore(t)
	for i := 0; i < MaxBufferedUploads; i++ {
		s.buffers <- struct{}{}
	}
	calls := 0
	handler := HTTPHandler{Store: s, Access: "read_write", Authorize: func(context.Context, string, RequestBinding, *OperationBinding) (Access, error) {
		calls++
		return access, nil
	}}
	req := httptest.NewRequest("PUT", "/mcp/transfers/00000000-0000-0000-0000-000000000000/chunks/0", strings.NewReader("chunk"))
	req.Header.Set("Content-Type", ContentType)
	req.Header.Set("Nebartva-Request", "opaque")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 503 || calls != 0 {
		t.Fatalf("saturated buffers status=%d calls=%d", response.Code, calls)
	}
}
func TestHTTPRoundtripAndBoundaryDenials(t *testing.T) {
	s, access, binding := httpStore(t)
	body := []byte("abc")
	input := PrepareUpload{Operation: "fixture", Context: map[string]json.RawMessage{}, Filename: "fixture.bin", MIMEType: ContentType, SizeBytes: 3, SHA256: Digest(body)}
	d, err := s.ReserveUpload(access, binding, input)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	handler := HTTPHandler{Store: s, Access: "read_write", Authorize: func(_ context.Context, token string, observed RequestBinding, op *OperationBinding) (Access, error) {
		calls++
		if op == nil || op.Operation != "fixture" {
			t.Error("wrong capability requirement")
		}
		return access, nil
	}}
	request := func(method, path, digest string, data []byte) *http.Request {
		req := httptest.NewRequest(method, path, bytes.NewReader(data))
		req.Header.Set("Content-Type", ContentType)
		req.Header.Set("Nebartva-Request", syntheticAttestation(digest))
		return req
	}
	path := "/mcp/transfers/" + d.TransferID + "/content"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request("PUT", path, Digest(body), body))
	if response.Code != 200 || calls != 1 {
		t.Fatalf("upload %d %s", response.Code, response.Body.String())
	}
	// A freshly authorized foreign session still cannot access this handle.
	foreign := handler
	foreign.Authorize = func(context.Context, string, RequestBinding, *OperationBinding) (Access, error) {
		a := access
		a.Session = "foreign"
		return a, nil
	}
	response = httptest.NewRecorder()
	foreign.ServeHTTP(response, request("PUT", path, Digest(body), body))
	if response.Code != 404 {
		t.Fatalf("foreign status=%d", response.Code)
	}
	readonly := handler
	readonly.Access = "read"
	response = httptest.NewRecorder()
	readonly.ServeHTTP(response, request("PUT", path, Digest(body), body))
	if response.Code != 403 {
		t.Fatal("readonly accepted write")
	}
	before := calls
	req := request("PUT", path, Digest(body), body)
	req.Header.Set("Authorization", "Bearer synthetic")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 401 || calls != before {
		t.Fatal("mixed credentials reached authority")
	}
	req = request("PUT", path, Digest(body), body)
	req.Header.Add("Nebartva-Request", "duplicate")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 401 {
		t.Fatal("duplicate attestation accepted")
	}
	// The reservation digest cannot authorize different actual bytes.
	other, err := s.ReserveUpload(access, binding, input)
	if err != nil {
		t.Fatal(err)
	}
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request("PUT", "/mcp/transfers/"+other.TransferID+"/content", Digest(body), []byte("xyz")))
	if response.Code != 400 {
		t.Fatalf("bad body status=%d", response.Code)
	}
	state, err := s.Status(access, other.TransferID)
	if err != nil || state.Status != "reserved" {
		t.Fatal("unverified bytes became ready")
	}
}
func TestHTTPDownloadIntervals(t *testing.T) {
	s, access, binding := httpStore(t)
	d, err := s.PrepareDownload(context.Background(), access, binding, "fixture.bin", ContentType, func(context.Context) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader("abcdef")), nil })
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		d, err = s.Status(access, d.TransferID)
		if err != nil {
			t.Fatal(err)
		}
		if d.Status == "ready" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if d.Status != "ready" {
		t.Fatal("producer never became ready")
	}
	handler := HTTPHandler{Store: s, Access: "read", Authorize: func(context.Context, string, RequestBinding, *OperationBinding) (Access, error) {
		return access, nil
	}}
	req := httptest.NewRequest("GET", "/mcp/transfers/"+d.TransferID+"/content?offset=2&length=3", nil)
	req.Header.Set("Content-Type", ContentType)
	req.Header.Set("Nebartva-Request", syntheticAttestation(Digest(nil)))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, req)
	if response.Code != 200 || response.Body.String() != "cde" || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("interval %d %s", response.Code, response.Body.String())
	}
}
