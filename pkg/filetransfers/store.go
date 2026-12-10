package filetransfers

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// Access is trusted service input, obtained from a successful online Nebartva
// authorization for this operation. Never construct it from MCP arguments or
// an unverified attestation. Session is the verified session fingerprint, not a
// session assertion. A zero deadline represents an approved standing grant.
type Access struct {
	AgentID, Session string
	GrantDeadline    time.Time
}

// OperationBinding is produced by the service's strict operation registry and
// authorization resolver. Context and Authorization contain canonical resource
// selectors and capability requirements, never credentials or attestations.
type OperationBinding struct {
	Operation              string
	Context, Authorization json.RawMessage
	MaxFileBytes           int64
}

type StoreLimits struct {
	MaxFileBytes, MaxReservedBytes, MaxSessionBytes int64
	MaxHandles, MaxSessionHandles                   int
}

func DefaultStoreLimits() StoreLimits {
	return StoreLimits{DefaultMaxFileBytes, 32 << 30, 8 << 30, 256, 64}
}

type StoreOptions struct {
	Directory, Origin, ServiceID string
	Limits                       StoreLimits
	Now                          func() time.Time
}

type storeRecord struct {
	Descriptor         Descriptor       `json:"descriptor"`
	AgentID            string           `json:"agent_id"`
	Session            string           `json:"session"`
	Binding            OperationBinding `json:"binding"`
	Reserved           int64            `json:"reserved"`
	Receiver           string           `json:"receiver,omitempty"`
	ContentUnavailable bool             `json:"content_unavailable,omitempty"`
}

type Store struct {
	mu              sync.Mutex
	db              *sql.DB
	root            *os.Root
	lock            *os.File
	origin, service string
	limits          StoreLimits
	now             func() time.Time
	ctx             context.Context
	cancel          context.CancelFunc
	buffers         chan struct{}
	active          map[string]context.CancelFunc
	wg              sync.WaitGroup
	closed          bool
}

type StoreError struct{ TransferError }

func (e *StoreError) Error() string { return e.Message }
func failure(code string) error {
	return &StoreError{canonicalError(code)}
}

func canonicalObject(raw json.RawMessage) (json.RawMessage, error) {
	var v map[string]any
	if DecodeStrict(raw, &v) != nil || v == nil {
		return nil, ErrInvalid
	}
	if !safeContextNumbers(v) {
		return nil, ErrInvalid
	}
	b, e := json.Marshal(v)
	return b, e
}
func safeContextNumbers(value any) bool {
	switch v := value.(type) {
	case json.Number:
		number, ok := new(big.Rat).SetString(string(v))
		if !ok {
			return false
		}
		// Integers within the JSON safe range only: no fractions or exponents
		// beyond it, so every language reads the same value.
		if !number.IsInt() || !number.Num().IsInt64() {
			return false
		}
		n := number.Num().Int64()
		return n >= -MaxSafeInteger && n <= MaxSafeInteger
	case map[string]any:
		for _, child := range v {
			if !safeContextNumbers(child) {
				return false
			}
		}
	case []any:
		for _, child := range v {
			if !safeContextNumbers(child) {
				return false
			}
		}
	}
	return true
}
func privateOwner(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Getuid()
}
func rejectSymlinkParents(path string) error {
	current := string(filepath.Separator)
	for _, part := range strings.Split(strings.TrimPrefix(path, current), string(filepath.Separator)) {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return ErrInvalid
		}
	}
	return nil
}

func normalizeBinding(b OperationBinding, maximum int64) (OperationBinding, error) {
	if !validString(b.Operation) || b.MaxFileBytes < 0 || b.MaxFileBytes > maximum {
		return b, ErrInvalid
	}
	var err error
	if b.Context, err = canonicalObject(b.Context); err != nil {
		return b, err
	}
	if b.Authorization, err = canonicalObject(b.Authorization); err != nil {
		return b, err
	}
	return b, nil
}
func sameBinding(a, b OperationBinding) bool {
	return a.Operation == b.Operation && bytes.Equal(a.Context, b.Context) && bytes.Equal(a.Authorization, b.Authorization)
}

// NewStore opens a single-process persistent staging engine. The private root,
// SQLite file and lock cannot be symlinks; an OS lock rejects concurrent owners.
func NewStore(o StoreOptions) (*Store, error) {
	if ValidateOrigin(o.Origin) != nil || !validString(o.ServiceID) || o.Directory == "" {
		return nil, ErrInvalid
	}
	if o.Limits == (StoreLimits{}) {
		o.Limits = DefaultStoreLimits()
	}
	l := o.Limits
	if l.MaxFileBytes < 1 || l.MaxFileBytes > MaxSafeInteger || l.MaxReservedBytes < l.MaxFileBytes || l.MaxReservedBytes > MaxSafeInteger || l.MaxSessionBytes < l.MaxFileBytes || l.MaxSessionBytes > l.MaxReservedBytes || l.MaxHandles < 1 || l.MaxSessionHandles < 1 || l.MaxSessionHandles > l.MaxHandles {
		return nil, ErrInvalid
	}
	absolute, e := filepath.Abs(o.Directory)
	if e != nil {
		return nil, ErrInvalid
	}
	if e = rejectSymlinkParents(absolute); e != nil {
		return nil, e
	}
	if e = os.MkdirAll(absolute, 0700); e != nil {
		return nil, failure("unavailable")
	}
	real, e := filepath.EvalSymlinks(absolute)
	if e != nil || real != absolute {
		return nil, ErrInvalid
	}
	info, e := os.Lstat(absolute)
	if e != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, ErrInvalid
	}
	if !privateOwner(info) {
		return nil, ErrInvalid
	}
	root, e := os.OpenRoot(absolute)
	if e != nil {
		return nil, failure("unavailable")
	}
	fail := func(err error) (*Store, error) { root.Close(); return nil, err }
	for _, name := range []string{"staging.db", "staging.db-wal", "staging.db-shm", "store.lock"} {
		info, err := root.Lstat(name)
		if err == nil {
			if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !privateOwner(info) {
				return fail(ErrInvalid)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fail(failure("unavailable"))
		}
	}
	lock, e := root.OpenFile("store.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return fail(failure("unavailable"))
	}
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		return fail(failure("conflict"))
	}
	file, e := root.OpenFile("staging.db", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		lock.Close()
		return fail(failure("unavailable"))
	}
	file.Close()
	dburl := url.URL{Scheme: "file", Path: filepath.Join(absolute, "staging.db")}
	db, e := sql.Open("sqlite", dburl.String()+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if e != nil {
		lock.Close()
		return fail(failure("unavailable"))
	}
	db.SetMaxOpenConns(1)
	_, e = db.Exec(`CREATE TABLE IF NOT EXISTS transfers (id TEXT PRIMARY KEY, record BLOB NOT NULL); CREATE TABLE IF NOT EXISTS chunks (transfer_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, size INTEGER NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(transfer_id,chunk_index));`)
	if e != nil {
		db.Close()
		lock.Close()
		return fail(failure("unavailable"))
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Store{db: db, root: root, lock: lock, origin: o.Origin, service: o.ServiceID, limits: l, now: o.Now, ctx: ctx, cancel: cancel, buffers: make(chan struct{}, MaxBufferedUploads), active: map[string]context.CancelFunc{}}
	if e = s.recover(); e != nil {
		s.Close()
		return nil, e
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		tick := time.NewTicker(time.Minute)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.mu.Lock()
				_ = s.cleanupLocked()
				s.mu.Unlock()
			}
		}
	}()
	return s, nil
}

func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.cancel()
	for _, cancel := range s.active {
		cancel()
	}
	s.mu.Unlock()
	s.wg.Wait()
	e := s.db.Close()
	s.root.Close()
	s.lock.Close()
	return e
}
func (s *Store) checkAccess(a Access) error {
	if s.closed {
		return failure("unavailable")
	}
	if !validString(a.AgentID) || !validString(a.Session) {
		return failure("unauthenticated")
	}
	if !a.GrantDeadline.IsZero() && !s.now().Before(a.GrantDeadline) {
		return failure("permission_denied")
	}
	return nil
}
func (s *Store) load(id string) (storeRecord, error) {
	var r storeRecord
	if !uuidPattern.MatchString(id) {
		return r, failure("not_found")
	}
	var raw []byte
	if e := s.db.QueryRow("SELECT record FROM transfers WHERE id=?", id).Scan(&raw); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return r, failure("not_found")
		}
		return r, failure("unavailable")
	}
	if DecodeStrict(raw, &r) != nil || r.Descriptor.Validate(s.origin) != nil {
		return r, failure("unavailable")
	}
	return r, nil
}
func saveRecord(exec interface {
	Exec(string, ...any) (sql.Result, error)
}, r storeRecord) error {
	raw, e := json.Marshal(r)
	if e != nil {
		return failure("unavailable")
	}
	_, e = exec.Exec("INSERT INTO transfers(id,record) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET record=excluded.record", r.Descriptor.TransferID, raw)
	if e != nil {
		return failure("unavailable")
	}
	return nil
}
func (s *Store) owned(a Access, id string) (storeRecord, error) {
	var r storeRecord
	if e := s.checkAccess(a); e != nil {
		return r, e
	}
	if e := s.cleanupLocked(); e != nil {
		return r, e
	}
	r, e := s.load(id)
	if e != nil {
		return r, e
	}
	if r.AgentID != a.AgentID || r.Session != a.Session {
		return storeRecord{}, failure("not_found")
	}
	// An owned transfer past its TTL is transfer_expired until its record is
	// removed an hour later, whatever its terminal state.
	if s.now().Unix() >= r.Descriptor.ExpiresAt || r.Descriptor.Status == "expired" {
		return storeRecord{}, failure("transfer_expired")
	}
	return r, nil
}
func terminal(status string) bool {
	return status == "consumed" || status == "released" || status == "expired" || status == "failed"
}
func freshID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", e
	}
	b[6] = (b[6] & 15) | 64
	b[8] = (b[8] & 63) | 128
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}
func (s *Store) list() ([]storeRecord, error) {
	rows, e := s.db.Query("SELECT record FROM transfers")
	if e != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	var all []storeRecord
	for rows.Next() {
		var raw []byte
		var r storeRecord
		if rows.Scan(&raw) != nil || DecodeStrict(raw, &r) != nil || r.Descriptor.Validate(s.origin) != nil {
			return nil, failure("unavailable")
		}
		all = append(all, r)
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return all, nil
}
func (s *Store) removeBytes(id string) error {
	entries, e := fs.ReadDir(s.root.FS(), ".")
	if e != nil {
		return failure("unavailable")
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), id+".") {
			if e = s.root.Remove(entry.Name()); e != nil && !errors.Is(e, os.ErrNotExist) {
				return failure("unavailable")
			}
		}
	}
	_, e = s.db.Exec("DELETE FROM chunks WHERE transfer_id=?", id)
	if e != nil {
		return failure("unavailable")
	}
	return nil
}
func (s *Store) cleanupLocked() error {
	all, e := s.list()
	if e != nil {
		return e
	}
	for _, r := range all {
		id := r.Descriptor.TransferID
		if s.now().Unix() >= r.Descriptor.ExpiresAt && !terminal(r.Descriptor.Status) {
			if cancel, active := s.active[id]; active {
				cancel()
				continue
			}
			r.Descriptor.Status = "expired"
			r.Descriptor.Error = nil
			r.Reserved = 0
			r.Receiver = ""
			if e = saveRecord(s.db, r); e != nil {
				return e
			}
			if e = s.removeBytes(id); e != nil {
				return e
			}
		}
		if terminal(r.Descriptor.Status) {
			if _, active := s.active[id]; !active {
				if e = s.removeBytes(id); e != nil {
					return e
				}
			}
		}
		if terminal(r.Descriptor.Status) && s.now().Unix() >= r.Descriptor.ExpiresAt+3600 {
			if _, e = s.db.Exec("DELETE FROM transfers WHERE id=?", id); e != nil {
				return failure("unavailable")
			}
		}
	}
	return nil
}
func (s *Store) recover() error {
	all, e := s.list()
	if e != nil {
		return e
	}
	kept := map[string]bool{}
	for _, r := range all {
		id := r.Descriptor.TransferID
		if r.Descriptor.Status == "receiving" {
			r.Descriptor.Status = "reserved"
			r.Receiver = ""
			if e = saveRecord(s.db, r); e != nil {
				return e
			}
		}
		if r.Descriptor.Status == "preparing" {
			r.Descriptor.Status = "failed"
			r.Descriptor.Error = ptrError(canonicalError("unavailable"))
			r.Reserved = 0
			if e = saveRecord(s.db, r); e != nil {
				return e
			}
		}
		if r.Descriptor.Status == "ready" || r.Descriptor.Status == "claimed" {
			if !r.ContentUnavailable && s.verifyStagedContent(r) == nil {
				kept[id+".content"] = true
			} else {
				r.ContentUnavailable = true
				r.Reserved = 0
				if r.Descriptor.Status == "ready" {
					r.Descriptor.Status = "failed"
					r.Descriptor.Error = ptrError(canonicalError("unavailable"))
				}
				if e = saveRecord(s.db, r); e != nil {
					return e
				}
			}
		}
	}
	rows, e := s.db.Query("SELECT transfer_id,chunk_index FROM chunks")
	if e != nil {
		return failure("unavailable")
	}
	for rows.Next() {
		var id string
		var index int64
		if rows.Scan(&id, &index) != nil {
			rows.Close()
			return failure("unavailable")
		}
		kept[chunkName(id, index)] = true
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return failure("unavailable")
	}
	entries, e := fs.ReadDir(s.root.FS(), ".")
	if e != nil {
		return failure("unavailable")
	}
	for _, entry := range entries {
		n := entry.Name()
		if n == "staging.db" || n == "staging.db-wal" || n == "staging.db-shm" || n == "store.lock" {
			continue
		}
		if !kept[n] {
			if e = s.root.Remove(n); e != nil {
				return failure("unavailable")
			}
		}
	}
	return s.cleanupLocked()
}
func (s *Store) reserve(a Access, b OperationBinding, name, mime, direction string, size *int64, digest *string, reserved int64) (Descriptor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.checkAccess(a); e != nil {
		return Descriptor{}, e
	}
	if e := s.cleanupLocked(); e != nil {
		return Descriptor{}, e
	}
	if !validFilename(name) || !validMime(mime) {
		return Descriptor{}, ErrInvalid
	}
	all, e := s.list()
	if e != nil {
		return Descriptor{}, e
	}
	var total, session int64
	var handles, sessionHandles int
	for _, r := range all {
		if terminal(r.Descriptor.Status) {
			continue
		}
		total += r.Reserved
		handles++
		if r.AgentID == a.AgentID && r.Session == a.Session {
			session += r.Reserved
			sessionHandles++
		}
	}
	if reserved > s.limits.MaxReservedBytes-total || reserved > s.limits.MaxSessionBytes-session || handles >= s.limits.MaxHandles || sessionHandles >= s.limits.MaxSessionHandles {
		return Descriptor{}, failure("quota_exceeded")
	}
	id, e := freshID()
	if e != nil {
		return Descriptor{}, failure("unavailable")
	}
	status := "reserved"
	if direction == "download" {
		status = "preparing"
	}
	d := Descriptor{TransferID: id, ServiceID: s.service, Direction: direction, Status: status, Filename: name, MIMEType: mime, SizeBytes: size, SHA256: digest, ExpiresAt: s.now().Add(time.Duration(TransferTTLSeconds) * time.Second).Unix(), URL: s.origin + "/mcp/transfers/" + id + "/content", ChunkSizeBytes: ChunkSize}
	if d.Validate(s.origin) != nil {
		return Descriptor{}, ErrInvalid
	}
	r := storeRecord{Descriptor: d, AgentID: a.AgentID, Session: a.Session, Binding: b, Reserved: reserved}
	if e = saveRecord(s.db, r); e != nil {
		return Descriptor{}, e
	}
	return d, nil
}
func (s *Store) ReserveUpload(a Access, b OperationBinding, p PrepareUpload) (Descriptor, error) {
	var e error
	b, e = normalizeBinding(b, s.limits.MaxFileBytes)
	if e != nil {
		return Descriptor{}, e
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return Descriptor{}, ErrInvalid
	}
	if _, e = ParsePrepareUpload(raw); e != nil {
		return Descriptor{}, e
	}
	ctx, _ := json.Marshal(p.Context)
	canonical, e := canonicalObject(ctx)
	if e != nil || p.Operation != b.Operation || !bytes.Equal(canonical, b.Context) {
		return Descriptor{}, ErrInvalid
	}
	if p.SizeBytes > b.MaxFileBytes {
		return Descriptor{}, failure("too_large")
	}
	size, digest := p.SizeBytes, p.SHA256
	return s.reserve(a, b, p.Filename, p.MIMEType, "upload", &size, &digest, size)
}
func (s *Store) Status(a Access, id string) (Descriptor, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.owned(a, id)
	return r.Descriptor, e
}
func (s *Store) Release(a Access, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.owned(a, id)
	if e != nil {
		return false, e
	}
	if r.Descriptor.Status == "claimed" {
		return false, failure("transfer_in_use")
	}
	if terminal(r.Descriptor.Status) {
		return true, nil
	}
	r.Descriptor.Status = "released"
	r.Receiver = ""
	r.Reserved = 0
	r.Descriptor.Error = nil
	if e = saveRecord(s.db, r); e != nil {
		return false, e
	}
	if cancel, ok := s.active[id]; ok {
		cancel()
	} else {
		e = s.removeBytes(id)
	}
	return e == nil, e
}
func (s *Store) RequestBinding(a Access, id string) (OperationBinding, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.owned(a, id)
	return r.Binding, e
}

func (s *Store) deadline(a Access, r storeRecord) time.Time {
	deadline := s.now().Add(5 * time.Minute)
	expiry := time.Unix(r.Descriptor.ExpiresAt, 0)
	if expiry.Before(deadline) {
		deadline = expiry
	}
	if !a.GrantDeadline.IsZero() && a.GrantDeadline.Before(deadline) {
		deadline = a.GrantDeadline
	}
	return deadline
}
func chunkName(id string, index int64) string { return fmt.Sprintf("%s.chunk.%d", id, index) }
func contentName(id string) string            { return id + ".content" }
