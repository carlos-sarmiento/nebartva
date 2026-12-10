package filetransfers

import (
	"context"
	"io"
	"os"
	"sync"
)

// claimedReadKey and claimedReadLease are private service callback capabilities.
// They are never serialized or accepted through MCP/HTTP authentication.
type claimedReadKey struct{}
type claimedReadLease struct {
	store              *Store
	id, agent, session string
	binding            OperationBinding
	ctx                context.Context
	mu                 sync.Mutex
	live               bool
	readers            map[*claimedReader]struct{}
}

func (l *claimedReadLease) revoke() {
	l.mu.Lock()
	l.live = false
	readers := make([]*claimedReader, 0, len(l.readers))
	for reader := range l.readers {
		readers = append(readers, reader)
	}
	l.mu.Unlock()
	for _, reader := range readers {
		_ = reader.Close()
	}
}

// OpenClaimedRead opens an independent, seekable reader of the exact upload
// currently being consumed by this Store's UploadConsumer callback. Only the
// callback context (or a derived context) carries this private capability. There
// is no transfer identifier, file path, provider credential, or bearer interface.
// Readers close when the callback ends or either context is canceled. Persisted
// uncertain claims do not grant read access. The caller should still Close.
func (s *Store) OpenClaimedRead(ctx context.Context) (io.ReadSeekCloser, error) {
	if ctx == nil {
		return nil, failure("not_found")
	}
	lease, ok := ctx.Value(claimedReadKey{}).(*claimedReadLease)
	if !ok || lease.store != s || ctx.Err() != nil || lease.ctx.Err() != nil {
		return nil, failure("not_found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lease.mu.Lock()
	defer lease.mu.Unlock()
	if !lease.live || s.closed || ctx.Err() != nil || lease.ctx.Err() != nil {
		return nil, failure("not_found")
	}
	if _, active := s.active[lease.id]; !active {
		return nil, failure("not_found")
	}
	record, err := s.load(lease.id)
	if err != nil {
		return nil, err
	}
	if record.Descriptor.Status != "claimed" || record.Descriptor.Direction != "upload" || record.ContentUnavailable || record.AgentID != lease.agent || record.Session != lease.session || !sameBinding(record.Binding, lease.binding) || s.now().Unix() >= record.Descriptor.ExpiresAt {
		return nil, failure("not_found")
	}
	file, err := s.openData(contentName(lease.id))
	if err != nil {
		return nil, err
	}
	reader := &claimedReader{file: file, ctx: ctx, claimCtx: lease.ctx, lease: lease}
	lease.readers[reader] = struct{}{}
	// Cancellation callbacks only close the file. Close removes the reader after
	// callbacks have been registered, without reversing the lease lock ordering.
	reader.stopContext = context.AfterFunc(ctx, reader.closeFile)
	reader.stopClaim = context.AfterFunc(lease.ctx, reader.closeFile)
	return reader, nil
}

type claimedReader struct {
	file                   *os.File
	ctx, claimCtx          context.Context
	lease                  *claimedReadLease
	mu                     sync.Mutex
	closed                 bool
	stopContext, stopClaim func() bool
}

func (r *claimedReader) closeFile() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.closed {
		r.closed = true
		_ = r.file.Close()
	}
}
func (r *claimedReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if err := r.claimCtx.Err(); err != nil {
		return 0, err
	}
	if r.closed {
		return 0, os.ErrClosed
	}
	return r.file.Read(p)
}
func (r *claimedReader) Seek(offset int64, whence int) (int64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	if err := r.claimCtx.Err(); err != nil {
		return 0, err
	}
	if r.closed {
		return 0, os.ErrClosed
	}
	return r.file.Seek(offset, whence)
}
func (r *claimedReader) Close() error {
	r.closeFile()
	r.stopContext()
	r.stopClaim()
	r.lease.mu.Lock()
	delete(r.lease.readers, r)
	r.lease.mu.Unlock()
	return nil
}
