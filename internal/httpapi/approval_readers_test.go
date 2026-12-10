package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/authority"
	"github.com/carlos-sarmiento/nebartva/internal/config"
	"github.com/carlos-sarmiento/nebartva/internal/store"
)

func TestOperatorManagesApprovalReaders(t *testing.T) {
	imported := strings.Repeat("y", 32)
	cfg := &config.Config{Server: config.ServerConfig{PublicOrigin: "https://nebartva.example.test"}, Identity: config.IdentityConfig{SessionFingerprintKey: config.Secret(base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))}, Browser: testBrowser(), ApprovalReaders: config.ApprovalReaders{"wallboard": {Token: config.Secret(imported)}}}
	persistent, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer persistent.Close()
	if err := persistent.Bootstrap(t.Context(), cfg, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, authority.New(cfg, persistent))
	if err != nil {
		t.Fatal(err)
	}
	operatorCall := func(method, path, body string, authenticated, csrf bool) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, cfg.Server.PublicOrigin+"/operator/api/"+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:4321"
		if authenticated {
			asOperator(r, "operator", "session-1")
		}
		if csrf {
			withCSRF(s, r, "operator", "session-1")
		}
		w := httptest.NewRecorder()
		s.PublicHandler().ServeHTTP(w, r)
		return w
	}
	feed := func(token string) int {
		t.Helper()
		r := httptest.NewRequest("GET", "/v1/approvals/pending", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServiceHandler().ServeHTTP(w, r)
		return w.Code
	}
	list := func() []map[string]any {
		t.Helper()
		w := operatorCall("GET", "approval-readers", "", true, false)
		if w.Code != 200 {
			t.Fatalf("list: %d %s", w.Code, w.Body.String())
		}
		var body struct {
			Readers []map[string]any `json:"readers"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body.Readers
	}
	issued := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		if w.Code != 200 {
			t.Fatalf("issue: %d %s", w.Code, w.Body.String())
		}
		var body struct {
			ReaderID string `json:"reader_id"`
			Token    string `json:"token"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || len(body.Token) != 64 || strings.Trim(body.Token, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != "" {
			t.Fatalf("issued credential: %s", w.Body.String())
		}
		return body.Token
	}

	if w := operatorCall("GET", "approval-readers", "", false, false); w.Code != 401 {
		t.Fatalf("anonymous list: %d", w.Code)
	}
	for _, path := range []string{"create", "rotate", "state", "delete"} {
		if w := operatorCall("POST", "approval-readers/"+path, `{"reader_id":"wallboard"}`, true, false); w.Code != 403 {
			t.Fatalf("%s without CSRF: %d", path, w.Code)
		}
	}
	// The imported YAML reader is listed, without any credential material,
	// and shows its last read once it has read the feed.
	readers := list()
	if len(readers) != 1 || readers[0]["id"] != "wallboard" || readers[0]["enabled"] != true || readers[0]["last_read_at"] != nil {
		t.Fatalf("imported reader: %v", readers)
	}
	if feed(imported) != 200 {
		t.Fatal("imported credential rejected")
	}
	if list()[0]["last_read_at"] == nil {
		t.Fatal("last read not recorded")
	}
	raw := operatorCall("GET", "approval-readers", "", true, false).Body.String()
	if strings.Contains(raw, imported) || strings.Contains(raw, "hash") || strings.Contains(raw, "token\"") {
		t.Fatalf("list exposed credential material: %s", raw)
	}

	created := issued(operatorCall("POST", "approval-readers/create", `{"reader_id":"wall-panel"}`, true, true))
	if feed(created) != 200 {
		t.Fatal("created credential rejected")
	}
	for _, c := range []struct{ path, body, want string }{
		{"create", `{"reader_id":"wall-panel"}`, "approval_reader_exists"},
		{"create", `{"reader_id":"Not Valid"}`, "invalid_reader_id"},
		{"create", `{"reader_id":""}`, "invalid_request"},
		{"create", `{"reader_id":"x","token":"chosen"}`, "invalid_request"},
		{"state", `{"reader_id":"wall-panel"}`, "invalid_request"},
		{"rotate", `{"reader_id":"wall-panel","enabled":true}`, "invalid_request"},
		{"rotate", `{"reader_id":"nobody"}`, "approval_reader_not_found"},
		{"delete", `{"reader_id":"nobody"}`, "approval_reader_not_found"},
	} {
		if w := operatorCall("POST", "approval-readers/"+c.path, c.body, true, true); !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s %s: %d %s", c.path, c.body, w.Code, w.Body.String())
		}
	}

	// Descriptions are optional on create, required by describe, refused
	// elsewhere, and bounded to one display line.
	described := issued(operatorCall("POST", "approval-readers/create", `{"reader_id":"kitchen","description":"  Kitchen tablet  "}`, true, true))
	if feed(described) != 200 {
		t.Fatal("described reader credential rejected")
	}
	for _, c := range []struct{ path, body, want string }{
		{"describe", `{"reader_id":"kitchen"}`, "invalid_request"},
		{"rotate", `{"reader_id":"kitchen","description":"x"}`, "invalid_request"},
		{"describe", `{"reader_id":"kitchen","description":"` + strings.Repeat("d", 201) + `"}`, "invalid_reader_description"},
		{"describe", `{"reader_id":"kitchen","description":"two\nlines"}`, "invalid_reader_description"},
		{"create", `{"reader_id":"other","description":"bad\tvalue"}`, "invalid_reader_description"},
		{"describe", `{"reader_id":"nobody","description":"x"}`, "approval_reader_not_found"},
	} {
		if w := operatorCall("POST", "approval-readers/"+c.path, c.body, true, true); !strings.Contains(w.Body.String(), c.want) {
			t.Fatalf("%s %s: %d %s", c.path, c.body, w.Code, w.Body.String())
		}
	}
	if w := operatorCall("POST", "approval-readers/describe", `{"reader_id":"wallboard","description":"Status dashboard in the office"}`, true, true); w.Code != 200 {
		t.Fatalf("describe: %d %s", w.Code, w.Body.String())
	}
	descriptions := map[string]any{}
	for _, reader := range list() {
		descriptions[reader["id"].(string)] = reader["description"]
	}
	if descriptions["kitchen"] != "Kitchen tablet" || descriptions["wallboard"] != "Status dashboard in the office" || descriptions["wall-panel"] != "" {
		t.Fatalf("descriptions: %v", descriptions)
	}
	if w := operatorCall("POST", "approval-readers/state", `{"reader_id":"kitchen","enabled":false}`, true, true); w.Code != 200 {
		t.Fatal("disable kitchen")
	}
	if w := operatorCall("POST", "approval-readers/delete", `{"reader_id":"kitchen"}`, true, true); w.Code != 200 {
		t.Fatal("delete kitchen")
	}

	rotated := issued(operatorCall("POST", "approval-readers/rotate", `{"reader_id":"wallboard"}`, true, true))
	if feed(imported) != 401 || feed(rotated) != 200 {
		t.Fatal("rotation did not replace the credential")
	}
	if w := operatorCall("POST", "approval-readers/state", `{"reader_id":"wallboard","enabled":false}`, true, true); w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	if feed(rotated) != 401 {
		t.Fatal("disabled reader still reads")
	}
	if w := operatorCall("POST", "approval-readers/delete", `{"reader_id":"wall-panel"}`, true, true); w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body.String())
	}
	if feed(created) != 401 {
		t.Fatal("deleted reader still reads")
	}
	if readers := list(); len(readers) != 1 || readers[0]["enabled"] != false {
		t.Fatalf("final readers: %v", readers)
	}
}
