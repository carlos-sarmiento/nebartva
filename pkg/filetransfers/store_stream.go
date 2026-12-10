package filetransfers

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"time"
)

func (s *Store) openData(name string) (*os.File, error) {
	info, e := s.root.Lstat(name)
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !privateOwner(info) {
		return nil, failure("unavailable")
	}
	f, e := s.root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, failure("unavailable")
	}
	return f, nil
}
func (s *Store) privateFile(name string) (*os.File, error) {
	f, e := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return nil, failure("unavailable")
	}
	return f, nil
}
func digestReader(ctx context.Context, destination io.Writer, source io.Reader, limit int64) (int64, string, error) {
	// HTTP request bodies and producer streams are closable; cancellation closes
	// them to interrupt a blocked read. Other Reader implementations must honor ctx.
	stop := func() bool { return true }
	if closer, ok := source.(io.Closer); ok {
		stop = context.AfterFunc(ctx, func() { _ = closer.Close() })
	}
	defer stop()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(destination, h), io.LimitReader(&streamContextReader{ctx: ctx, reader: source}, limit+1))
	if e == nil {
		e = ctx.Err()
	}
	return n, base64.RawURLEncoding.EncodeToString(h.Sum(nil)), e
}

type streamContextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r *streamContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.reader.Read(p)
}

// Receive accepts only a preauthorized request. expectedBodyDigest is the digest
// approved by Nebartva for this exact request, not a caller-supplied trusted hash.
// The caller must authorize before invoking this function or reading body bytes.
func (s *Store) Receive(ctx context.Context, a Access, id string, index *int64, expectedBodyDigest string, body io.Reader) (Descriptor, error) {
	if body == nil || ValidateDigest(expectedBodyDigest) != nil {
		return Descriptor{}, ErrInvalid
	}
	s.mu.Lock()
	r, e := s.owned(a, id)
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	if r.Descriptor.Direction != "upload" {
		s.mu.Unlock()
		return Descriptor{}, ErrInvalid
	}
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_expired")
	}
	if _, busy := s.active[id]; busy || r.Descriptor.Status == "receiving" {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	if r.Descriptor.Status != "reserved" && r.Descriptor.Status != "ready" {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	expected := *r.Descriptor.SizeBytes
	name := contentName(id)
	replay := r.Descriptor.Status == "ready"
	priorDigest := ""
	if index != nil {
		if expected == 0 || *index < 0 || *index > (expected-1)/ChunkSize {
			s.mu.Unlock()
			return Descriptor{}, ErrInvalid
		}
		expected = min(ChunkSize, expected-*index*ChunkSize)
		name = chunkName(id, *index)
		var priorSize int64
		err := s.db.QueryRow("SELECT size,digest FROM chunks WHERE transfer_id=? AND chunk_index=?", id, *index).Scan(&priorSize, &priorDigest)
		if err == nil {
			replay = true
			if priorSize != expected || priorDigest != expectedBodyDigest {
				s.mu.Unlock()
				return Descriptor{}, failure("conflict")
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			s.mu.Unlock()
			return Descriptor{}, failure("unavailable")
		}
	} else if expected > ChunkSize {
		s.mu.Unlock()
		return Descriptor{}, failure("too_large")
	}
	if index == nil && expectedBodyDigest != *r.Descriptor.SHA256 {
		s.mu.Unlock()
		return Descriptor{}, ErrInvalid
	}
	if r.Descriptor.Status == "ready" && index != nil && priorDigest == "" {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	lease, e := freshID()
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, failure("unavailable")
	}
	partial := id + ".partial." + lease
	var file *os.File
	if !replay {
		file, e = s.privateFile(partial)
		if e != nil {
			s.mu.Unlock()
			return Descriptor{}, e
		}
		r.Descriptor.Status = "receiving"
		r.Receiver = lease
		if e = saveRecord(s.db, r); e != nil {
			file.Close()
			s.root.Remove(partial)
			s.mu.Unlock()
			return Descriptor{}, e
		}
	}
	admitted, cancel := context.WithDeadline(ctx, s.deadline(a, r))
	s.active[id] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer cancel()
	sink := io.Writer(io.Discard)
	if file != nil {
		sink = file
	}
	n, actual, streamErr := digestReader(admitted, sink, body, expected)
	if file != nil {
		if streamErr == nil {
			streamErr = file.Sync()
		}
		if closeErr := file.Close(); streamErr == nil {
			streamErr = closeErr
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
	defer s.root.Remove(partial)
	current, loadErr := s.load(id)
	if loadErr != nil {
		return Descriptor{}, loadErr
	}
	if current.Descriptor.Status == "released" || current.Descriptor.Status == "expired" {
		_ = s.removeBytes(id)
		return Descriptor{}, failure("transfer_expired")
	}
	if s.now().Unix() >= current.Descriptor.ExpiresAt || admitted.Err() != nil {
		if !replay {
			current.Descriptor.Status = "reserved"
			current.Receiver = ""
			_ = saveRecord(s.db, current)
		}
		_ = s.cleanupLocked()
		return Descriptor{}, s.admissionError(a, current)
	}
	if streamErr != nil || n != expected || actual != expectedBodyDigest {
		if !replay {
			current.Descriptor.Status = "reserved"
			current.Receiver = ""
			if e = saveRecord(s.db, current); e != nil {
				return Descriptor{}, e
			}
		}
		if streamErr != nil {
			return Descriptor{}, failure("unavailable")
		}
		if n > expected {
			return Descriptor{}, failure("too_large")
		}
		return Descriptor{}, ErrInvalid
	}
	if replay {
		return current.Descriptor, nil
	}
	if current.Receiver != lease || current.Descriptor.Status != "receiving" {
		return Descriptor{}, failure("conflict")
	}
	if e = s.durableRename(partial, name); e != nil {
		_ = s.root.Remove(name)
		current.Receiver = ""
		current.Descriptor.Status = "reserved"
		_ = saveRecord(s.db, current)
		return Descriptor{}, failure("unavailable")
	}
	current.Receiver = ""
	current.Descriptor.Status = "reserved"
	if index == nil {
		current.Descriptor.Status = "ready"
		if e = saveRecord(s.db, current); e != nil {
			s.root.Remove(name)
			return Descriptor{}, e
		}
	} else {
		tx, e := s.db.Begin()
		if e != nil {
			s.root.Remove(name)
			return Descriptor{}, failure("unavailable")
		}
		if _, e = tx.Exec("INSERT INTO chunks(transfer_id,chunk_index,size,digest) VALUES(?,?,?,?)", id, *index, n, actual); e == nil {
			e = saveRecord(tx, current)
		}
		if e != nil {
			tx.Rollback()
			s.root.Remove(name)
			return Descriptor{}, failure("unavailable")
		}
		if e = tx.Commit(); e != nil {
			return Descriptor{}, failure("unavailable")
		}
	}
	return current.Descriptor, nil
}

// Complete assembles only verified immutable chunks and independently verifies
// the reserved whole-file size and digest before publication as ready.
func (s *Store) Complete(ctx context.Context, a Access, id string) (Descriptor, error) {
	s.mu.Lock()
	r, e := s.owned(a, id)
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	if r.Descriptor.Direction != "upload" {
		s.mu.Unlock()
		return Descriptor{}, ErrInvalid
	}
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_expired")
	}
	if r.Descriptor.Status == "ready" {
		s.mu.Unlock()
		return r.Descriptor, nil
	}
	if _, busy := s.active[id]; busy {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	if r.Descriptor.Status != "reserved" {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	size := *r.Descriptor.SizeBytes
	if size == 0 {
		// An empty file has no chunks and uses the whole-file route.
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_not_ready")
	}
	var count int64
	if e = s.db.QueryRow("SELECT COUNT(*) FROM chunks WHERE transfer_id=?", id).Scan(&count); e != nil {
		s.mu.Unlock()
		return Descriptor{}, failure("unavailable")
	}
	if count != (size+ChunkSize-1)/ChunkSize {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_not_ready")
	}
	lease, e := freshID()
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, failure("unavailable")
	}
	partial := id + ".partial." + lease
	file, e := s.privateFile(partial)
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	r.Descriptor.Status = "receiving"
	r.Receiver = lease
	if e = saveRecord(s.db, r); e != nil {
		file.Close()
		s.root.Remove(partial)
		s.mu.Unlock()
		return Descriptor{}, e
	}
	admitted, cancel := context.WithDeadline(ctx, s.deadline(a, r))
	s.active[id] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer cancel()
	hash := sha256.New()
	var total int64
	for index := int64(0); index < count; index++ {
		input, openErr := s.openData(chunkName(id, index))
		if openErr != nil {
			e = openErr
			break
		}
		expected := min(ChunkSize, size-total)
		n, digest, copyErr := digestReader(admitted, io.MultiWriter(file, hash), input, expected)
		input.Close()
		var knownSize int64
		var knownDigest string
		s.mu.Lock()
		lookupErr := s.db.QueryRow("SELECT size,digest FROM chunks WHERE transfer_id=? AND chunk_index=?", id, index).Scan(&knownSize, &knownDigest)
		s.mu.Unlock()
		if copyErr != nil || lookupErr != nil || n != expected || n != knownSize || digest != knownDigest {
			e = failure("unavailable")
			break
		}
		total += n
	}
	if e == nil {
		e = file.Sync()
	}
	if closeErr := file.Close(); e == nil {
		e = closeErr
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
	defer s.root.Remove(partial)
	current, err := s.load(id)
	if err != nil {
		return Descriptor{}, err
	}
	if current.Descriptor.Status == "released" || current.Descriptor.Status == "expired" {
		_ = s.removeBytes(id)
		return Descriptor{}, failure("transfer_expired")
	}
	if current.Receiver != lease {
		return Descriptor{}, failure("conflict")
	}
	current.Receiver = ""
	current.Descriptor.Status = "reserved"
	if s.now().Unix() >= current.Descriptor.ExpiresAt || admitted.Err() != nil {
		_ = saveRecord(s.db, current)
		_ = s.cleanupLocked()
		return Descriptor{}, s.admissionError(a, current)
	}
	actual := base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
	if e != nil || total != size || actual != *current.Descriptor.SHA256 {
		_ = saveRecord(s.db, current)
		if e != nil {
			return Descriptor{}, failure("unavailable")
		}
		return Descriptor{}, ErrInvalid
	}
	if e = s.durableRename(partial, contentName(id)); e != nil {
		_ = s.root.Remove(contentName(id))
		_ = saveRecord(s.db, current)
		return Descriptor{}, failure("unavailable")
	}
	current.Descriptor.Status = "ready"
	if e = saveRecord(s.db, current); e != nil {
		return Descriptor{}, e
	}
	// Chunk receipt rows remain until release/expiry to validate exact retries.
	for i := int64(0); i < count; i++ {
		_ = s.root.Remove(chunkName(id, i))
	}
	return current.Descriptor, nil
}

// OpenDownload returns a read-only handle after an online-authorized ownership
// check. The HTTP adapter must close it at Deadline and sign exact intervals.
type DownloadFile struct {
	*os.File
	Descriptor Descriptor
	Deadline   time.Time
}

func (s *Store) OpenDownload(a Access, id string) (DownloadFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.owned(a, id)
	if e != nil {
		return DownloadFile{}, e
	}
	if r.Descriptor.Direction != "download" {
		return DownloadFile{}, ErrInvalid
	}
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		return DownloadFile{}, failure("transfer_expired")
	}
	if r.Descriptor.Status != "ready" {
		return DownloadFile{}, failure("transfer_not_ready")
	}
	f, e := s.openData(contentName(id))
	if e != nil {
		return DownloadFile{}, e
	}
	return DownloadFile{File: f, Descriptor: r.Descriptor, Deadline: s.deadline(a, r)}, nil
}

func (s *Store) admissionError(a Access, r storeRecord) error {
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		return failure("transfer_expired")
	}
	if !a.GrantDeadline.IsZero() && !s.now().Before(a.GrantDeadline) {
		return failure("permission_denied")
	}
	return failure("unavailable")
}

// File data must already be synced. Persist the directory entry before a DB
// commit publishes ready, so restart cannot expose a missing renamed file.
func (s *Store) durableRename(source, destination string) error {
	if err := s.root.Rename(source, destination); err != nil {
		return failure("unavailable")
	}
	directory, err := s.root.Open(".")
	if err != nil {
		return failure("unavailable")
	}
	defer directory.Close()
	if err = directory.Sync(); err != nil {
		return failure("unavailable")
	}
	return nil
}
func (s *Store) verifyStagedContent(r storeRecord) error {
	file, err := s.openData(contentName(r.Descriptor.TransferID))
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || r.Descriptor.SizeBytes == nil || r.Descriptor.SHA256 == nil || info.Size() != *r.Descriptor.SizeBytes {
		return failure("unavailable")
	}
	n, digest, err := digestReader(s.ctx, io.Discard, file, *r.Descriptor.SizeBytes)
	if err != nil || n != *r.Descriptor.SizeBytes || digest != *r.Descriptor.SHA256 {
		return failure("unavailable")
	}
	return nil
}
