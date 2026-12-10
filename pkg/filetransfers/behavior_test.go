package filetransfers_test

// Runs the shared behavior scenarios (contracts/file-transfers/fixtures/
// behavior.json) against this package through its real MCP adapter (go-sdk),
// HTTP handler, and service hooks, with a fake authority and a frozen clock.
// This is validation against synthetic fixtures, not a system test.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	ft "github.com/carlos-sarmiento/nebartva/pkg/filetransfers"
	"github.com/carlos-sarmiento/nebartva/pkg/filetransfers/mcpsdk"
	official "github.com/modelcontextprotocol/go-sdk/mcp"
)

type behaviorDocument struct {
	Now              int64          `json:"now"`
	Service          map[string]any `json:"service"`
	DefaultAuthority map[string]any `json:"default_authority"`
	DefaultHeaders   [][2]string    `json:"default_headers"`
	Cases            []behaviorCase `json:"cases"`
}

type behaviorCase struct {
	Name    string            `json:"name"`
	Service map[string]any    `json:"service"`
	Steps   []json.RawMessage `json:"steps"`
}

type authorityCall struct {
	Requirement any
	Binding     map[string]any
}

type behaviorHarness struct {
	t         *testing.T
	doc       *behaviorDocument
	now       time.Time
	clockMu   sync.Mutex
	authority map[string]any
	calls     []authorityCall
	callsMu   sync.Mutex
	saved     map[string]string
	store     *ft.Store
	reg       *ft.Registration
	handler   http.Handler
	session   *official.ClientSession
	hold      chan struct{}
	access    string
	barrier   sync.Mutex
	started   int
	arrived   *sync.Cond
}

func generated(n, offset int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i + offset) % 256)
	}
	return b
}

func bodyOf(raw any) []byte {
	spec, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	if text, ok := spec["utf8"].(string); ok {
		return []byte(text)
	}
	n, _ := spec["generate"].(float64)
	offset, _ := spec["offset"].(float64)
	return generated(int(n), int(offset))
}

func (h *behaviorHarness) clock() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.now
}

func (h *behaviorHarness) substitute(value any) any {
	switch v := value.(type) {
	case string:
		for name, id := range h.saved {
			v = strings.ReplaceAll(v, "{"+name+"}", id)
		}
		return v
	case map[string]any:
		out := map[string]any{}
		for key, item := range v {
			out[key] = h.substitute(item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = h.substitute(item)
		}
		return out
	}
	return value
}

func (h *behaviorHarness) authorize(binding *ft.OperationBinding, request *ft.RequestBinding) (ft.Access, error) {
	call := authorityCall{}
	if binding != nil {
		var requirement any
		_ = json.Unmarshal(binding.Authorization, &requirement)
		call.Requirement = requirement
	}
	if request != nil {
		b := map[string]any{"method": request.Method, "path_query": request.PathQuery, "content_type": request.Headers["content-type"], "body_sha256": request.BodySHA256}
		if request.IdempotencyKey != "" {
			b["idempotency_key"] = request.IdempotencyKey
		}
		call.Binding = b
	}
	h.callsMu.Lock()
	h.calls = append(h.calls, call)
	a := h.authority
	h.callsMu.Unlock()
	switch a["result"] {
	case "deny":
		return ft.Access{}, &ft.StoreError{TransferError: ft.TransferError{Code: "permission_denied", Message: "denied by fixture"}}
	case "unauthenticated":
		return ft.Access{}, &ft.StoreError{TransferError: ft.TransferError{Code: "unauthenticated", Message: "fixture identity"}}
	case "fail":
		return ft.Access{}, errors.New("fixture authority diagnostics")
	}
	access := ft.Access{AgentID: a["agent"].(string), Session: a["session"].(string)}
	if seconds, ok := a["grant_expires_in"].(float64); ok {
		access.GrantDeadline = h.clock().Add(time.Duration(seconds) * time.Second)
	}
	return access, nil
}

func number(m map[string]any, key string, fallback int64) int64 {
	if v, ok := m[key].(float64); ok {
		return int64(v)
	}
	return fallback
}

// constructBehavior builds a store and registration with the construct
// overrides and reports whether construction succeeded as expected.
func constructBehavior(t *testing.T, doc *behaviorDocument, c behaviorCase, spec map[string]any, ok bool) {
	service := map[string]any{}
	for k, v := range doc.Service {
		service[k] = v
	}
	for k, v := range spec {
		service[k] = v
	}
	limits := ft.DefaultStoreLimits()
	if l, ok := service["limits"].(map[string]any); ok {
		limits.MaxFileBytes = number(l, "max_file_bytes", limits.MaxFileBytes)
		limits.MaxReservedBytes = number(l, "max_reserved_bytes", limits.MaxReservedBytes)
		limits.MaxSessionBytes = number(l, "max_session_bytes", limits.MaxSessionBytes)
		limits.MaxHandles = int(number(l, "max_handles", int64(limits.MaxHandles)))
		limits.MaxSessionHandles = int(number(l, "max_session_handles", int64(limits.MaxSessionHandles)))
	}
	store, err := ft.NewStore(ft.StoreOptions{Directory: filepath.Join(t.TempDir(), "staging"), Origin: service["origin"].(string), ServiceID: service["service_id"].(string), Limits: limits})
	if err == nil {
		defer store.Close()
		schema, _ := json.Marshal(service["context_schema"])
		operations := map[string]ft.Operation{}
		for _, raw := range service["operations"].([]any) {
			op := raw.(map[string]any)
			id := op["id"].(string)
			operations[id] = ft.Operation{ID: id, Upload: op["upload"].(bool), Download: op["download"].(bool), MaxFileBytes: number(service, "operation_max_file_bytes", 0), ContextSchema: schema,
				Resolve: func(context.Context, json.RawMessage) (ft.OperationBinding, error) {
					return ft.OperationBinding{}, ft.ErrInvalid
				}}
		}
		registration := &ft.Registration{Store: store, Operations: operations, Access: "read_write", Upload: true, Download: true,
			Authorize: func(context.Context, any, *ft.OperationBinding) (ft.Access, error) { return ft.Access{}, ft.ErrInvalid }}
		_, err = mcpsdk.NewServer(&official.Implementation{Name: "fixture", Version: "1"}, nil, registration)
	}
	if (err == nil) != ok {
		t.Fatalf("construction error = %v, want ok=%v", err, ok)
	}
	_ = c
}

func newBehaviorHarness(t *testing.T, doc *behaviorDocument, c behaviorCase) *behaviorHarness {
	service := map[string]any{}
	for k, v := range doc.Service {
		service[k] = v
	}
	for k, v := range c.Service {
		service[k] = v
	}
	h := &behaviorHarness{t: t, doc: doc, now: time.Unix(doc.Now, 0), saved: map[string]string{}, hold: make(chan struct{}), access: service["access"].(string)}
	h.authority = map[string]any{}
	for k, v := range doc.DefaultAuthority {
		h.authority[k] = v
	}
	limits := ft.DefaultStoreLimits()
	if l, ok := service["limits"].(map[string]any); ok {
		limits.MaxFileBytes = number(l, "max_file_bytes", limits.MaxFileBytes)
		limits.MaxReservedBytes = number(l, "max_reserved_bytes", limits.MaxReservedBytes)
		limits.MaxSessionBytes = number(l, "max_session_bytes", limits.MaxSessionBytes)
		limits.MaxHandles = int(number(l, "max_handles", int64(limits.MaxHandles)))
		limits.MaxSessionHandles = int(number(l, "max_session_handles", int64(limits.MaxSessionHandles)))
	}
	store, err := ft.NewStore(ft.StoreOptions{Directory: filepath.Join(t.TempDir(), "staging"), Origin: service["origin"].(string), ServiceID: service["service_id"].(string), Limits: limits, Now: h.clock})
	if err != nil {
		t.Fatal(err)
	}
	h.store = store
	schema, _ := json.Marshal(service["context_schema"])
	accepted, _ := json.Marshal(service["accepted_context"])
	authorization := service["authorization"].(map[string]any)
	maximum := number(service, "operation_max_file_bytes", 0)
	operations := map[string]ft.Operation{}
	for _, raw := range service["operations"].([]any) {
		op := raw.(map[string]any)
		id := op["id"].(string)
		requirement, _ := json.Marshal(authorization[id])
		operations[id] = ft.Operation{ID: id, Upload: op["upload"].(bool), Download: op["download"].(bool), MaxFileBytes: maximum, ContextSchema: schema,
			Resolve: func(_ context.Context, raw json.RawMessage) (ft.OperationBinding, error) {
				var got, want any
				if json.Unmarshal(raw, &got) != nil || json.Unmarshal(accepted, &want) != nil || !reflect.DeepEqual(got, want) {
					return ft.OperationBinding{}, ft.ErrInvalid
				}
				return ft.OperationBinding{Operation: id, Context: accepted, Authorization: requirement, MaxFileBytes: maximum}, nil
			}}
	}
	h.reg = &ft.Registration{Store: store, Operations: operations, Access: h.access, Upload: h.access == "read_write", Download: true,
		Authorize: func(_ context.Context, _ any, binding *ft.OperationBinding) (ft.Access, error) {
			return h.authorize(binding, nil)
		}}
	h.handler = ft.HTTPHandler{Store: store, Access: h.access, Authorize: func(_ context.Context, _ string, request ft.RequestBinding, binding *ft.OperationBinding) (ft.Access, error) {
		return h.authorize(binding, &request)
	}}
	server, err := mcpsdk.NewServer(&official.Implementation{Name: "fixture", Version: "1"}, nil, h.reg)
	if err != nil {
		t.Fatal(err)
	}
	serverTransport, clientTransport := official.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), serverTransport, nil); err != nil {
		t.Fatal(err)
	}
	h.session, err = official.NewClient(&official.Implementation{Name: "fixture-client", Version: "1"}, nil).Connect(t.Context(), clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		close(h.hold)
		h.session.Close()
		store.Close()
	})
	return h
}

// waitBarrier counts this producer as started and waits until n have
// started; it fails after 10 seconds, so serialized producers never pass.
func (h *behaviorHarness) waitBarrier(n int) bool {
	h.barrier.Lock()
	defer h.barrier.Unlock()
	if h.arrived == nil {
		h.arrived = sync.NewCond(&h.barrier)
	}
	h.started++
	h.arrived.Broadcast()
	deadline := time.Now().Add(10 * time.Second)
	for h.started < n {
		if time.Now().After(deadline) {
			return false
		}
		timer := time.AfterFunc(50*time.Millisecond, func() {
			h.barrier.Lock()
			h.arrived.Broadcast()
			h.barrier.Unlock()
		})
		h.arrived.Wait()
		timer.Stop()
	}
	return true
}

func (h *behaviorHarness) defaultAccess() ft.Access {
	return ft.Access{AgentID: "agent-a", Session: "session-a"}
}

func jsonEqual(t *testing.T, label string, got, want any) {
	t.Helper()
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	var gv, wv any
	_ = json.Unmarshal(g, &gv)
	_ = json.Unmarshal(w, &wv)
	if !reflect.DeepEqual(gv, wv) {
		t.Fatalf("%s:\n got %s\nwant %s", label, g, w)
	}
}

func (h *behaviorHarness) save(step map[string]any, value any) {
	name, ok := step["save"].(string)
	if !ok {
		return
	}
	raw, _ := json.Marshal(value)
	var d struct {
		TransferID string `json:"transfer_id"`
		Result     struct {
			TransferID string `json:"transfer_id"`
		} `json:"result_transfer"`
	}
	_ = json.Unmarshal(raw, &d)
	if d.TransferID == "" {
		h.t.Fatalf("step %v returned no transfer to save", step)
	}
	h.saved[name] = d.TransferID
}

func (h *behaviorHarness) checkResult(label string, expect any, value any, failure error) {
	e, _ := expect.(map[string]any)
	if e == nil {
		return
	}
	if want, ok := e["error"]; ok {
		if failure == nil {
			h.t.Fatalf("%s: expected error, got %v", label, value)
		}
		jsonEqual(h.t, label, ft.ErrorResponse(failure), h.substitute(want))
		return
	}
	if failure != nil {
		h.t.Fatalf("%s: unexpected error %v", label, ft.ErrorResponse(failure))
	}
	if want, ok := e["result"]; ok {
		jsonEqual(h.t, label, value, h.substitute(want))
	}
}

func (h *behaviorHarness) run(steps []json.RawMessage) {
	for index, raw := range steps {
		var step map[string]any
		if err := json.Unmarshal(raw, &step); err != nil {
			h.t.Fatal(err)
		}
		label := fmt.Sprintf("step %d", index)
		// authority_calls checks the calls made by the preceding action step.
		for _, action := range []string{"tool", "http", "export", "consume", "reconcile"} {
			if step[action] != nil {
				h.callsMu.Lock()
				h.calls = nil
				h.callsMu.Unlock()
			}
		}
		switch {
		case step["authority"] != nil:
			h.callsMu.Lock()
			h.authority = step["authority"].(map[string]any)
			h.callsMu.Unlock()
		case step["advance"] != nil:
			h.clockMu.Lock()
			h.now = h.now.Add(time.Duration(step["advance"].(float64)) * time.Second)
			h.clockMu.Unlock()
		case step["authority_calls"] != nil:
			h.callsMu.Lock()
			got := h.calls
			h.calls = nil
			h.callsMu.Unlock()
			want := step["authority_calls"].([]any)
			if len(got) != len(want) {
				h.t.Fatalf("%s: %d authority calls, want %d: %+v", label, len(got), len(want), got)
			}
			for i, item := range want {
				w := h.substitute(item).(map[string]any)
				jsonEqual(h.t, label+" requirement", got[i].Requirement, w["requirement"])
				if b, ok := w["binding"]; ok {
					jsonEqual(h.t, label+" binding", got[i].Binding, b)
				}
			}
		case step["usage"] != nil:
			want := step["expect"].(map[string]any)
			listed, err := h.session.ListResources(h.t.Context(), nil)
			if err != nil {
				h.t.Fatalf("%s: %v", label, err)
			}
			found := false
			for _, resource := range listed.Resources {
				if resource.URI == want["uri"] {
					found = resource.Name == want["name"] && resource.MIMEType == want["mime_type"]
				}
			}
			if !found {
				h.t.Fatalf("%s: usage resource not listed as %v", label, want)
			}
			read, err := h.session.ReadResource(h.t.Context(), &official.ReadResourceParams{URI: want["uri"].(string)})
			if err != nil || len(read.Contents) != 1 {
				h.t.Fatalf("%s: %v", label, err)
			}
			if read.Contents[0].Text != want["text"] || read.Contents[0].MIMEType != want["mime_type"] {
				h.t.Fatalf("%s: usage text differs", label)
			}
		case step["construct"] != nil:
			h.t.Fatalf("%s: construct must be the only step", label)
		case step["list_tools"] != nil:
			result, err := h.session.ListTools(h.t.Context(), nil)
			if err != nil {
				h.t.Fatalf("%s: %v", label, err)
			}
			jsonEqual(h.t, label, normalizeTools(result.Tools), normalizeTools(step["expect"].(map[string]any)["tools"]))
		case step["capability"] != nil:
			jsonEqual(h.t, label, h.reg.Capability(), step["expect"])
		case step["tool"] != nil:
			arguments := h.substitute(step["arguments"])
			result, err := h.session.CallTool(h.t.Context(), &official.CallToolParams{Name: step["tool"].(string), Arguments: arguments})
			if err != nil {
				h.t.Fatalf("%s: %v", label, err)
			}
			e, _ := step["expect"].(map[string]any)
			if want, ok := e["error"]; ok {
				if !result.IsError {
					h.t.Fatalf("%s: expected error, got %v", label, result.StructuredContent)
				}
				jsonEqual(h.t, label, result.StructuredContent, h.substitute(want))
			} else {
				if result.IsError {
					raw, _ := json.Marshal(result.StructuredContent)
					h.t.Fatalf("%s: unexpected error %s", label, raw)
				}
				h.save(step, result.StructuredContent)
				if want, ok := e["result"]; ok {
					jsonEqual(h.t, label, result.StructuredContent, h.substitute(want))
				}
			}
		case step["http"] != nil:
			h.http(label, step)
		case step["export"] != nil:
			spec := step["export"].(map[string]any)
			selector, _ := json.Marshal(h.doc.Service["accepted_context"])
			if c, ok := spec["context"]; ok {
				selector, _ = json.Marshal(c)
			}
			size := int(spec["size"].(float64))
			fail, _ := spec["fail"].(bool)
			hold, _ := spec["hold"].(bool)
			barrier, _ := spec["barrier"].(float64)
			export := h.doc.Service["export"].(map[string]any)
			descriptor, err := h.reg.PrepareDownload(h.t.Context(), nil, "fixture.export", selector, export["filename"].(string), export["mime_type"].(string), func(context.Context) (io.ReadCloser, error) {
				if hold {
					<-h.hold
					return nil, errors.New("held")
				}
				if fail {
					return nil, errors.New("fixture producer failure")
				}
				if barrier > 0 && !h.waitBarrier(int(barrier)) {
					return nil, errors.New("producers did not run concurrently")
				}
				return io.NopCloser(bytes.NewReader(generated(size, 0))), nil
			})
			if err == nil {
				h.save(step, descriptor)
			}
			h.checkResult(label, step["expect"], descriptor, err)
		case step["settle"] != nil:
			deadline := time.Now().Add(10 * time.Second)
			for _, id := range h.saved {
				for {
					d, err := h.store.Status(h.defaultAccess(), id)
					if err != nil || d.Status != "preparing" {
						break
					}
					if time.Now().After(deadline) {
						h.t.Fatal("download preparation did not settle")
					}
					time.Sleep(5 * time.Millisecond)
				}
			}
		case step["consume"] != nil:
			spec := step["consume"].(map[string]any)
			id, _ := spec["transfer_id"].(string)
			if name, ok := spec["transfer"].(string); ok {
				id = h.saved[name]
			}
			selector, _ := json.Marshal(h.doc.Service["accepted_context"])
			if c, ok := spec["context"]; ok {
				selector, _ = json.Marshal(c)
			}
			var read map[string]any
			_, err := h.reg.ConsumeUpload(h.t.Context(), nil, id, "fixture.import", selector, func(_ context.Context, body io.Reader) (ft.ConsumeOutcome, error) {
				data, err := io.ReadAll(body)
				if err != nil {
					return ft.ConsumeBeforeEffectFailure, err
				}
				sum := sha256.Sum256(data)
				read = map[string]any{"size_bytes": len(data), "sha256": base64.RawURLEncoding.EncodeToString(sum[:])}
				return ft.ConsumeOutcome(spec["outcome"].(string)), nil
			})
			e, _ := step["expect"].(map[string]any)
			if want, ok := e["error"]; ok {
				if err == nil {
					h.t.Fatalf("%s: expected error", label)
				}
				jsonEqual(h.t, label, ft.ErrorResponse(err), want)
			} else {
				if err != nil {
					h.t.Fatalf("%s: unexpected error %v", label, ft.ErrorResponse(err))
				}
				if want, ok := e["read"]; ok {
					jsonEqual(h.t, label, read, want)
				}
			}
		case step["reconcile"] != nil:
			spec := step["reconcile"].(map[string]any)
			selector, _ := json.Marshal(h.doc.Service["accepted_context"])
			_, err := h.reg.ReconcileUpload(h.t.Context(), nil, h.saved[spec["transfer"].(string)], "fixture.import", selector, ft.ConsumeOutcome(spec["outcome"].(string)))
			e, _ := step["expect"].(map[string]any)
			if want, ok := e["error"]; ok {
				if err == nil {
					h.t.Fatalf("%s: expected error", label)
				}
				jsonEqual(h.t, label, ft.ErrorResponse(err), want)
			} else if err != nil {
				h.t.Fatalf("%s: unexpected error %v", label, ft.ErrorResponse(err))
			}
		default:
			h.t.Fatalf("%s: unknown step %s", label, raw)
		}
	}
}

func (h *behaviorHarness) http(label string, step map[string]any) {
	spec := step["http"].(map[string]any)
	path := h.substitute(spec["path"]).(string)
	var body []byte
	if b, ok := spec["body"]; ok {
		body = bodyOf(b)
	}
	request := httptest.NewRequest(spec["method"].(string), "https://files.example.test"+path, bytes.NewReader(body))
	if body == nil {
		request = httptest.NewRequest(spec["method"].(string), "https://files.example.test"+path, nil)
	}
	headers := h.doc.DefaultHeaders
	if raw, ok := spec["headers"].([]any); ok {
		headers = nil
		for _, pair := range raw {
			p := pair.([]any)
			headers = append(headers, [2]string{p[0].(string), p[1].(string)})
		}
	}
	remove := map[string]bool{}
	if raw, ok := spec["remove_headers"].([]any); ok {
		for _, name := range raw {
			remove[strings.ToLower(name.(string))] = true
		}
	}
	add, _ := spec["add_headers"].(map[string]any)
	for _, pair := range headers {
		if remove[strings.ToLower(pair[0])] {
			continue
		}
		if _, replaced := add[pair[0]]; replaced {
			continue
		}
		request.Header[http.CanonicalHeaderKey(pair[0])] = append(request.Header[http.CanonicalHeaderKey(pair[0])], pair[1])
	}
	for name, value := range add {
		request.Header[http.CanonicalHeaderKey(name)] = []string{value.(string)}
	}
	recorder := httptest.NewRecorder()
	h.handler.ServeHTTP(recorder, request)
	expect := step["expect"].(map[string]any)
	if status := int(expect["status"].(float64)); recorder.Code != status {
		h.t.Fatalf("%s: status %d, want %d: %s", label, recorder.Code, status, recorder.Body.String())
	}
	if want, ok := expect["headers"].(map[string]any); ok {
		for name, value := range want {
			if got := recorder.Header().Get(name); got != value {
				h.t.Fatalf("%s: header %s = %q, want %q", label, name, got, value)
			}
		}
	}
	if want, ok := expect["json"]; ok {
		var got any
		if err := json.Unmarshal(recorder.Body.Bytes(), &got); err != nil {
			h.t.Fatalf("%s: body %q", label, recorder.Body.String())
		}
		jsonEqual(h.t, label, got, h.substitute(want))
	}
	if want, ok := expect["body"]; ok {
		if !bytes.Equal(recorder.Body.Bytes(), bodyOf(want)) {
			h.t.Fatalf("%s: body differs (%d bytes)", label, recorder.Body.Len())
		}
	}
}

// normalizeTools keeps the compared tool fields. An absent readOnlyHint is
// false (the MCP default), and a top-level $schema an SDK adds is ignored.
func normalizeTools(tools any) []map[string]any {
	raw, _ := json.Marshal(tools)
	var list []map[string]any
	_ = json.Unmarshal(raw, &list)
	out := []map[string]any{}
	for _, tool := range list {
		schema, _ := tool["inputSchema"].(map[string]any)
		delete(schema, "$schema")
		annotations, _ := tool["annotations"].(map[string]any)
		if annotations == nil {
			annotations = map[string]any{}
		}
		if _, ok := annotations["readOnlyHint"]; !ok {
			annotations["readOnlyHint"] = false
		}
		out = append(out, map[string]any{"name": tool["name"], "description": tool["description"], "inputSchema": schema, "annotations": annotations, "_meta": tool["_meta"]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out
}

func TestBehaviorScenarios(t *testing.T) {
	data, err := os.ReadFile("../../contracts/file-transfers/fixtures/behavior.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc behaviorDocument
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no behavior scenarios")
	}
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var first map[string]any
			_ = json.Unmarshal(c.Steps[0], &first)
			if spec, ok := first["construct"].(map[string]any); ok {
				constructBehavior(t, &doc, c, spec, first["expect"].(map[string]any)["ok"].(bool))
				return
			}
			h := newBehaviorHarness(t, &doc, c)
			h.run(c.Steps)
		})
	}
	t.Logf("file-transfer behavior: %d scenarios", len(doc.Cases))
}
