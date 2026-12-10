package filetransfers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testAccess() Access {
	return Access{AgentID: "fixture-agent", Session: "fixture-session", GrantDeadline: time.Now().Add(time.Hour)}
}
func testBinding() OperationBinding {
	return OperationBinding{Operation: "fixture.import", Context: json.RawMessage(`{"account":"fixture"}`), Authorization: json.RawMessage(`{"type":"fixture.write","payload":{"resource":"fixture"}}`), MaxFileBytes: DefaultMaxFileBytes}
}
func testStore(t *testing.T, limits StoreLimits) (*Store, StoreOptions) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "staging")
	o := StoreOptions{Directory: dir, Origin: "https://files.example.test", ServiceID: "fixture-files", Limits: limits}
	s, e := NewStore(o)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s, o
}
func reserveBytes(t *testing.T, s *Store, a Access, b OperationBinding, data []byte) Descriptor {
	t.Helper()
	var contextFields map[string]json.RawMessage
	if e := json.Unmarshal(b.Context, &contextFields); e != nil {
		t.Fatal(e)
	}
	d, e := s.ReserveUpload(a, b, PrepareUpload{Operation: b.Operation, Context: contextFields, Filename: "fixture.bin", MIMEType: ContentType, SizeBytes: int64(len(data)), SHA256: Digest(data)})
	if e != nil {
		t.Fatal(e)
	}
	return d
}
func receiveWhole(t *testing.T, s *Store, a Access, d Descriptor, data []byte) Descriptor {
	t.Helper()
	actual, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest(data), bytes.NewReader(data))
	if e != nil {
		t.Fatal(e)
	}
	return actual
}
func requireCode(t *testing.T, e error, code string) {
	t.Helper()
	var typed *StoreError
	if !errors.As(e, &typed) || typed.Code != code {
		t.Fatalf("error=%v want=%s", e, code)
	}
}

func TestStoreValidatedBytesOwnershipAndPersistence(t *testing.T) {
	s, o := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte{0, 255, 17, 0}
	d := reserveBytes(t, s, a, b, data)
	other := a
	other.Session = "other-session"
	_, e := s.Status(other, d.TransferID)
	requireCode(t, e, "not_found")
	other = a
	other.AgentID = "other-agent"
	_, e = s.Status(other, d.TransferID)
	requireCode(t, e, "not_found")
	_, e = s.Receive(context.Background(), a, d.TransferID, nil, Digest([]byte("bad")), bytes.NewReader([]byte("bad")))
	if e == nil {
		t.Fatal("digest mismatch admitted")
	}
	unchanged, e := s.Status(a, d.TransferID)
	if e != nil || unchanged.Status != "reserved" {
		t.Fatalf("status=%#v error=%v", unchanged, e)
	}
	ready := receiveWhole(t, s, a, d, data)
	if ready.Status != "ready" {
		t.Fatal(ready.Status)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = NewStore(o)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	wrong := b
	wrong.Context = json.RawMessage(`{"account":"another"}`)
	invoked := false
	_, e = s.ConsumeUpload(context.Background(), a, d.TransferID, wrong, func(context.Context, io.Reader) (ConsumeOutcome, error) { invoked = true; return ConsumeSucceeded, nil })
	requireCode(t, e, "not_found")
	if invoked {
		t.Fatal("wrong context reached provider")
	}
	result, e := s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(_ context.Context, r io.Reader) (ConsumeOutcome, error) {
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("bytes=%v error=%v", got, err)
		}
		return ConsumeSucceeded, nil
	})
	if e != nil || result.Status != "consumed" {
		t.Fatalf("result=%#v error=%v", result, e)
	}
	if _, e = os.Stat(filepath.Join(o.Directory, contentName(d.TransferID))); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("consumed bytes remain: %v", e)
	}
}

func TestStoreDoesNotReadBeforeTrustedAccess(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte{1}
	d := reserveBytes(t, s, a, b, data)
	reader := &observedReader{data: bytes.NewReader(data)}
	_, e := s.Receive(context.Background(), Access{}, d.TransferID, nil, Digest(data), reader)
	requireCode(t, e, "unauthenticated")
	if reader.reads.Load() != 0 {
		t.Fatal("bytes read without identity")
	}
	expired := a
	expired.GrantDeadline = time.Now().Add(-time.Second)
	_, e = s.Receive(context.Background(), expired, d.TransferID, nil, Digest(data), reader)
	requireCode(t, e, "permission_denied")
	if reader.reads.Load() != 0 {
		t.Fatal("bytes read with expired authority")
	}
	other := a
	other.Session = "other"
	_, e = s.Receive(context.Background(), other, d.TransferID, nil, Digest(data), reader)
	requireCode(t, e, "not_found")
	if reader.reads.Load() != 0 {
		t.Fatal("bytes read for another session")
	}
}

type observedReader struct {
	data  io.Reader
	reads atomic.Int32
}

func (r *observedReader) Read(p []byte) (int, error) { r.reads.Add(1); return r.data.Read(p) }

func TestStoreActualHashAndSizeAreRequired(t *testing.T) {
	for _, tt := range []struct {
		name   string
		source []byte
	}{{"changed-body", []byte("evil")}, {"overflow", []byte("goodOVERFLOW")}, {"short", []byte("g")}} {
		t.Run(tt.name, func(t *testing.T) {
			s, _ := testStore(t, StoreLimits{})
			a, b := testAccess(), testBinding()
			d := reserveBytes(t, s, a, b, []byte("good"))
			_, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest([]byte("good")), bytes.NewReader(tt.source))
			if e == nil {
				t.Fatal("unverified body accepted")
			}
			got, e := s.Status(a, d.TransferID)
			if e != nil || got.Status != "reserved" {
				t.Fatalf("status=%s error=%v", got.Status, e)
			}
			entries, e := os.ReadDir(s.root.Name())
			if e != nil {
				t.Fatal(e)
			}
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), d.TransferID+".") {
					t.Fatalf("partial survived: %s", entry.Name())
				}
			}
		})
	}
}

func TestStoreChunksAndImmutableRetries(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := make([]byte, ChunkSize+1)
	for i := range data {
		data[i] = byte(i)
	}
	d := reserveBytes(t, s, a, b, data)
	index := int64(1)
	if _, e := s.Receive(context.Background(), a, d.TransferID, &index, Digest(data[ChunkSize:]), bytes.NewReader(data[ChunkSize:])); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Complete(context.Background(), a, d.TransferID); e == nil {
		t.Fatal("missing chunk completed")
	}
	index = 0
	first := data[:ChunkSize]
	got, e := s.Receive(context.Background(), a, d.TransferID, &index, Digest(first), bytes.NewReader(first))
	if e != nil || got.Status != "reserved" {
		t.Fatalf("status=%s err=%v", got.Status, e)
	}
	if _, e = s.Receive(context.Background(), a, d.TransferID, &index, Digest(first), bytes.NewReader(first)); e != nil {
		t.Fatal("identical retry failed", e)
	}
	changed := append([]byte(nil), first...)
	changed[0] ^= 1
	_, e = s.Receive(context.Background(), a, d.TransferID, &index, Digest(changed), bytes.NewReader(changed))
	requireCode(t, e, "conflict")
	ready, e := s.Complete(context.Background(), a, d.TransferID)
	if e != nil || ready.Status != "ready" {
		t.Fatalf("status=%s err=%v", ready.Status, e)
	}
	// Receipts validate retries even after chunks have been assembled and removed.
	if _, e = s.Receive(context.Background(), a, d.TransferID, &index, Digest(first), bytes.NewReader(first)); e != nil {
		t.Fatal("completed retry failed", e)
	}
	_, e = s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(_ context.Context, r io.Reader) (ConsumeOutcome, error) {
		got, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(got, data) {
			t.Errorf("assembled bytes differ err=%v", err)
		}
		return ConsumeSucceeded, nil
	})
	if e != nil {
		t.Fatal(e)
	}
}

func TestStoreInterruptedAndConcurrentReceiver(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte("good")
	d := reserveBytes(t, s, a, b, data)
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() { _, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest(data), reader); done <- e }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		status, e := s.Status(a, d.TransferID)
		if e != nil {
			t.Fatal(e)
		}
		if status.Status == "receiving" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver never admitted")
		}
		time.Sleep(time.Millisecond)
	}
	_, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest(data), bytes.NewReader(data))
	requireCode(t, e, "conflict")
	if _, e = writer.Write(data[:1]); e != nil {
		t.Fatal(e)
	}
	writer.CloseWithError(errors.New("interrupted"))
	if e = <-done; e == nil {
		t.Fatal("interrupted stream succeeded")
	}
	status, e := s.Status(a, d.TransferID)
	if e != nil || status.Status != "reserved" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
	receiveWhole(t, s, a, d, data)
}

func TestStoreConsumeOutcomesAndReconciliation(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte("good")
	d := reserveBytes(t, s, a, b, data)
	receiveWhole(t, s, a, d, data)
	got, e := s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) {
		return ConsumeBeforeEffectFailure, errors.New("pre-effect")
	})
	if e == nil || got.Status != "ready" {
		t.Fatalf("status=%s err=%v", got.Status, e)
	}
	got, e = s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) {
		return ConsumeUncertain, errors.New("unknown provider response")
	})
	if e == nil || got.Status != "claimed" {
		t.Fatalf("status=%s err=%v", got.Status, e)
	}
	_, e = s.Release(a, d.TransferID)
	requireCode(t, e, "transfer_in_use")
	called := false
	_, e = s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) { called = true; return ConsumeSucceeded, nil })
	requireCode(t, e, "transfer_in_use")
	if called {
		t.Fatal("uncertain effect reran")
	}
	got, e = s.ReconcileUpload(a, d.TransferID, b, ConsumeBeforeEffectFailure)
	if e != nil || got.Status != "ready" {
		t.Fatalf("status=%s err=%v", got.Status, e)
	}
	got, e = s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) { panic("provider panic") })
	if e == nil || got.Status != "claimed" {
		t.Fatalf("panic status=%s err=%v", got.Status, e)
	}
	got, e = s.ReconcileUpload(a, d.TransferID, b, ConsumeSucceeded)
	if e != nil || got.Status != "consumed" {
		t.Fatalf("status=%s err=%v", got.Status, e)
	}
}

func TestStoreQuotasExpiryAndTombstones(t *testing.T) {
	limits := StoreLimits{MaxFileBytes: 16, MaxReservedBytes: 32, MaxSessionBytes: 16, MaxHandles: 3, MaxSessionHandles: 2}
	s, _ := testStore(t, limits)
	a, b := testAccess(), testBinding()
	b.MaxFileBytes = 16
	data := make([]byte, 8)
	first := reserveBytes(t, s, a, b, data)
	reserveBytes(t, s, a, b, data)
	_, e := s.ReserveUpload(a, b, PrepareUpload{Operation: b.Operation, Context: map[string]json.RawMessage{"account": json.RawMessage(`"fixture"`)}, Filename: "f", MIMEType: ContentType, SizeBytes: 1, SHA256: Digest([]byte{0})})
	requireCode(t, e, "quota_exceeded")
	other := a
	other.Session = "second"
	reserveBytes(t, s, other, b, data)
	third := a
	third.Session = "third"
	_, e = s.ReserveUpload(third, b, PrepareUpload{Operation: b.Operation, Context: map[string]json.RawMessage{"account": json.RawMessage(`"fixture"`)}, Filename: "f", MIMEType: ContentType, SizeBytes: 1, SHA256: Digest([]byte{0})})
	requireCode(t, e, "quota_exceeded")
	now := time.Now().Add(31 * time.Minute)
	s.mu.Lock()
	s.now = func() time.Time { return now }
	s.mu.Unlock()
	a.GrantDeadline = now.Add(time.Hour)
	_, e = s.Status(a, first.TransferID)
	requireCode(t, e, "transfer_expired")
	s.mu.Lock()
	now = now.Add(time.Hour)
	s.mu.Unlock()
	a.GrantDeadline = now.Add(time.Hour)
	_, e = s.Status(a, first.TransferID)
	requireCode(t, e, "not_found")
}

func TestStorePrivatePathsAndExclusiveOwner(t *testing.T) {
	s, o := testStore(t, StoreLimits{})
	if _, e := NewStore(o); e == nil {
		t.Fatal("concurrent store owner accepted")
	}
	s.Close()
	if e := os.Chmod(filepath.Join(o.Directory, "staging.db"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := NewStore(o); e == nil {
		t.Fatal("public sqlite accepted")
	}
	os.Chmod(filepath.Join(o.Directory, "staging.db"), 0600)
	parent := t.TempDir()
	target := filepath.Join(parent, "target")
	if e := os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(parent, "linked")
	if e := os.Symlink(target, link); e != nil {
		t.Fatal(e)
	}
	o.Directory = filepath.Join(link, "must-not-create")
	if _, e := NewStore(o); e == nil {
		t.Fatal("symlink parent accepted")
	}
	if _, e := os.Stat(filepath.Join(target, "must-not-create")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("created directory through symlink")
	}
}

func TestStoreContextNumbersDoNotCollide(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	b.Context = json.RawMessage(`{"account":"fixture","selector":9007199254740992}`)
	var fields map[string]json.RawMessage
	json.Unmarshal(b.Context, &fields)
	_, e := s.ReserveUpload(a, b, PrepareUpload{Operation: b.Operation, Context: fields, Filename: "f", MIMEType: ContentType, SizeBytes: 0, SHA256: Digest(nil)})
	if e == nil {
		t.Fatal("unsafe numeric context accepted")
	}
}

func waitDownload(t *testing.T, s *Store, a Access, id string) Descriptor {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		d, e := s.Status(a, id)
		if e != nil {
			t.Fatal(e)
		}
		if d.Status != "preparing" {
			return d
		}
		if time.Now().After(deadline) {
			t.Fatal("producer never finished")
		}
		time.Sleep(time.Millisecond)
	}
}
func TestStoreDownloadProducerAndFailure(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte{0, 255, 1}
	d, e := s.PrepareDownload(context.Background(), a, b, "download.bin", ContentType, func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if e != nil || d.Status != "preparing" || d.SHA256 != nil {
		t.Fatalf("d=%#v err=%v", d, e)
	}
	ready := waitDownload(t, s, a, d.TransferID)
	if ready.Status != "ready" || *ready.SHA256 != Digest(data) {
		t.Fatal("download not verified")
	}
	f, e := s.OpenDownload(a, d.TransferID)
	if e != nil {
		t.Fatal(e)
	}
	actual, e := io.ReadAll(f)
	f.Close()
	if e != nil || !bytes.Equal(actual, data) {
		t.Fatalf("bytes=%v err=%v", actual, e)
	}
	if _, e = s.Release(a, d.TransferID); e != nil {
		t.Fatal(e)
	}
	d, e = s.PrepareDownload(context.Background(), a, b, "download.bin", ContentType, func(context.Context) (io.ReadCloser, error) { return nil, errors.New("secret provider details") })
	if e != nil {
		t.Fatal(e)
	}
	failed := waitDownload(t, s, a, d.TransferID)
	if failed.Status != "failed" || failed.SHA256 != nil || strings.Contains(failed.Error.Message, "secret") {
		t.Fatalf("unsafe failed descriptor=%#v", failed)
	}
}

func TestStoreRestartRecoversPartialAndKeepsAcceptedChunks(t *testing.T) {
	s, o := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := make([]byte, ChunkSize+1)
	data[len(data)-1] = 255
	d := reserveBytes(t, s, a, b, data)
	index := int64(0)
	if _, e := s.Receive(context.Background(), a, d.TransferID, &index, Digest(data[:ChunkSize]), bytes.NewReader(data[:ChunkSize])); e != nil {
		t.Fatal(e)
	}
	// Synthetic durable crash boundary: accepted chunk plus an abandoned receiver.
	s.mu.Lock()
	r, e := s.load(d.TransferID)
	if e != nil {
		t.Fatal(e)
	}
	r.Descriptor.Status = "receiving"
	r.Receiver = "fixture-abandoned"
	if e = saveRecord(s.db, r); e != nil {
		t.Fatal(e)
	}
	s.mu.Unlock()
	partial := filepath.Join(o.Directory, d.TransferID+".partial.abandoned")
	if e = os.WriteFile(partial, []byte{99}, 0600); e != nil {
		t.Fatal(e)
	}
	preparing, e := s.reserve(a, b, "unfinalized.bin", ContentType, "download", nil, nil, b.MaxFileBytes)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = NewStore(o)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	status, e := s.Status(a, d.TransferID)
	if e != nil || status.Status != "reserved" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
	if _, e = os.Stat(partial); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("abandoned partial survived")
	}
	failed, e := s.Status(a, preparing.TransferID)
	if e != nil || failed.Status != "failed" || failed.SHA256 != nil {
		t.Fatalf("failed=%#v err=%v", failed, e)
	}
	index = 1
	if _, e = s.Receive(context.Background(), a, d.TransferID, &index, Digest(data[ChunkSize:]), bytes.NewReader(data[ChunkSize:])); e != nil {
		t.Fatal(e)
	}
	status, e = s.Complete(context.Background(), a, d.TransferID)
	if e != nil || status.Status != "ready" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
}

func TestStoreZeroByteFiles(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	d := reserveBytes(t, s, a, b, nil)
	d = receiveWhole(t, s, a, d, nil)
	if d.Status != "ready" {
		t.Fatal(d.Status)
	}
	out, e := s.PrepareDownload(context.Background(), a, b, "empty.bin", ContentType, func(context.Context) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(nil)), nil })
	if e != nil {
		t.Fatal(e)
	}
	ready := waitDownload(t, s, a, out.TransferID)
	if ready.Status != "ready" || *ready.SizeBytes != 0 || *ready.SHA256 != Digest(nil) {
		t.Fatalf("ready=%#v", ready)
	}
}

func TestStoreProducerAndReceiverCancellation(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	pipeReader, pipeWriter := io.Pipe()
	defer pipeWriter.Close()
	started := make(chan struct{})
	d, e := s.PrepareDownload(context.Background(), a, b, "blocked.bin", ContentType, func(context.Context) (io.ReadCloser, error) { close(started); return pipeReader, nil })
	if e != nil {
		t.Fatal(e)
	}
	<-started
	if _, e = s.Release(a, d.TransferID); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		_, active := s.active[d.TransferID]
		s.mu.Unlock()
		if !active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cancelled producer remained blocked")
		}
		time.Sleep(time.Millisecond)
	}
	status, e := s.Status(a, d.TransferID)
	if e != nil || status.Status != "released" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
	upload := reserveBytes(t, s, a, b, []byte("good"))
	reader, writer := io.Pipe()
	defer writer.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, e := s.Receive(ctx, a, upload.TransferID, nil, Digest([]byte("good")), reader); done <- e }()
	deadline = time.Now().Add(time.Second)
	for {
		d, e := s.Status(a, upload.TransferID)
		if e != nil {
			t.Fatal(e)
		}
		if d.Status == "receiving" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("cancelled receiver succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled receiver remained blocked")
	}
	status, e = s.Status(a, upload.TransferID)
	if e != nil || status.Status != "reserved" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
}

func TestStoreSixteenHandlesTwoSessionsAndFullCapacity(t *testing.T) {
	limits := StoreLimits{MaxFileBytes: 2, MaxReservedBytes: 32, MaxSessionBytes: 16, MaxHandles: 16, MaxSessionHandles: 8}
	s, _ := testStore(t, limits)
	a, b := testAccess(), testBinding()
	b.MaxFileBytes = 2
	other := a
	other.Session = "session-two"
	data := []byte{0, 255}
	var d Descriptor
	for i := 0; i < 8; i++ {
		d = reserveBytes(t, s, a, b, data)
		reserveBytes(t, s, other, b, data)
	}
	reader, writer := io.Pipe()
	done := make(chan error, 1)
	go func() { _, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest(data), reader); done <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		status, e := s.Status(a, d.TransferID)
		if e != nil {
			t.Fatal(e)
		}
		if status.Status == "receiving" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("receiver not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	fields := map[string]json.RawMessage{"account": json.RawMessage(`"fixture"`)}
	_, e := s.ReserveUpload(other, b, PrepareUpload{Operation: b.Operation, Context: fields, Filename: "full.bin", MIMEType: ContentType, SizeBytes: 2, SHA256: Digest(data)})
	requireCode(t, e, "quota_exceeded")
	writer.CloseWithError(errors.New("fixture interruption"))
	if e = <-done; e == nil {
		t.Fatal("interrupted full-capacity upload succeeded")
	}
	if _, e = s.Release(a, d.TransferID); e != nil {
		t.Fatal(e)
	}
	reserveBytes(t, s, a, b, data)
}

func TestStoreProducerPanicIsFailedAndSanitized(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	d, e := s.PrepareDownload(context.Background(), a, b, "panic.bin", ContentType, func(context.Context) (io.ReadCloser, error) { panic("secret provider panic") })
	if e != nil {
		t.Fatal(e)
	}
	failed := waitDownload(t, s, a, d.TransferID)
	if failed.Status != "failed" || failed.SHA256 != nil || strings.Contains(failed.Error.Message, "secret") {
		t.Fatalf("failed=%#v", failed)
	}
}

func TestStoreRestartNeverPublishesCorruptOrMissingContent(t *testing.T) {
	for _, state := range []string{"ready", "claimed"} {
		for _, corruption := range []string{"missing", "changed"} {
			t.Run(state+"/"+corruption, func(t *testing.T) {
				s, o := testStore(t, StoreLimits{})
				a, b := testAccess(), testBinding()
				data := []byte("good")
				d := reserveBytes(t, s, a, b, data)
				receiveWhole(t, s, a, d, data)
				if state == "claimed" {
					_, e := s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) { return ConsumeUncertain, nil })
					if e != nil {
						t.Fatal(e)
					}
				}
				if e := s.Close(); e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(o.Directory, contentName(d.TransferID))
				if corruption == "missing" {
					if e := os.Remove(path); e != nil {
						t.Fatal(e)
					}
				} else {
					if e := os.WriteFile(path, []byte("evil"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				s, e := NewStore(o)
				if e != nil {
					t.Fatal(e)
				}
				defer s.Close()
				status, e := s.Status(a, d.TransferID)
				if e != nil {
					t.Fatal(e)
				}
				if state == "ready" {
					if status.Status != "failed" {
						t.Fatalf("corrupt ready survived: %s", status.Status)
					}
				} else {
					if status.Status != "claimed" {
						t.Fatal("uncertain provider effect lost")
					}
					_, e = s.Release(a, d.TransferID)
					requireCode(t, e, "transfer_in_use")
					status, e = s.ReconcileUpload(a, d.TransferID, b, ConsumeBeforeEffectFailure)
					if e != nil || status.Status != "failed" {
						t.Fatalf("lost data became retryable ready: %s error=%v", status.Status, e)
					}
				}
			})
		}
	}
}

func TestStoreDurableSQLiteSettings(t *testing.T) {
	s, _ := testStore(t, StoreLimits{})
	var synchronous int
	var journal string
	if e := s.db.QueryRow("PRAGMA synchronous").Scan(&synchronous); e != nil {
		t.Fatal(e)
	}
	if e := s.db.QueryRow("PRAGMA journal_mode").Scan(&journal); e != nil {
		t.Fatal(e)
	}
	if synchronous != 2 || journal != "wal" {
		t.Fatalf("synchronous=%d journal=%s", synchronous, journal)
	}
}

func TestStoreReadyRetryPreservesDurableContentAndBlocksClaim(t *testing.T) {
	s, o := testStore(t, StoreLimits{})
	a, b := testAccess(), testBinding()
	data := []byte("good")
	d := reserveBytes(t, s, a, b, data)
	receiveWhole(t, s, a, d, data)
	reader, writer := io.Pipe()
	defer writer.Close()
	done := make(chan error, 1)
	go func() { _, e := s.Receive(context.Background(), a, d.TransferID, nil, Digest(data), reader); done <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		_, active := s.active[d.TransferID]
		record, e := s.load(d.TransferID)
		s.mu.Unlock()
		if e != nil {
			t.Fatal(e)
		}
		if record.Descriptor.Status != "ready" {
			t.Fatal("retry changed durable ready state")
		}
		if active {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("retry not admitted")
		}
		time.Sleep(time.Millisecond)
	}
	called := false
	_, e := s.ConsumeUpload(context.Background(), a, d.TransferID, b, func(context.Context, io.Reader) (ConsumeOutcome, error) { called = true; return ConsumeSucceeded, nil })
	requireCode(t, e, "conflict")
	if called {
		t.Fatal("claim overlapped receiver lease")
	}
	// Stop as at a process boundary: the pending retry cannot downgrade or remove
	// the previously durable verified content, even when it never supplies bytes.
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	if e = <-done; e == nil {
		t.Fatal("blocked retry succeeded without bytes")
	}
	s, e = NewStore(o)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	status, e := s.Status(a, d.TransferID)
	if e != nil || status.Status != "ready" {
		t.Fatalf("status=%s err=%v", status.Status, e)
	}
	actual, e := os.ReadFile(filepath.Join(o.Directory, contentName(d.TransferID)))
	if e != nil || !bytes.Equal(actual, data) {
		t.Fatalf("ready content lost: %q err=%v", actual, e)
	}
}
