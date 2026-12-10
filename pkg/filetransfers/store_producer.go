package filetransfers

import (
	"context"
	"io"
)

// DownloadProducer streams from a service-selected provider resource. No caller
// path or URL is accepted by the staging engine. The producer must honor ctx.
type DownloadProducer func(context.Context) (io.ReadCloser, error)

// PrepareDownload reserves the operation maximum, returns preparing, and runs a
// bounded producer independently of the MCP request's response lifetime. It
// never claims a size or digest until actual bytes are durably finalized.
func (s *Store) PrepareDownload(ctx context.Context, a Access, b OperationBinding, filename, mime string, produce DownloadProducer) (Descriptor, error) {
	if produce == nil || ctx.Err() != nil {
		return Descriptor{}, ErrInvalid
	}
	var e error
	b, e = normalizeBinding(b, s.limits.MaxFileBytes)
	if e != nil {
		return Descriptor{}, e
	}
	// Preparations start at once and run concurrently, bounded only by the
	// handle and byte reservations; nothing is queued.
	d, e := s.reserve(a, b, filename, mime, "download", nil, nil, b.MaxFileBytes)
	if e != nil {
		return Descriptor{}, e
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return Descriptor{}, failure("unavailable")
	}
	r, e := s.load(d.TransferID)
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	if r.Descriptor.Status != "preparing" {
		s.mu.Unlock()
		return r.Descriptor, nil
	}
	admitted, cancel := context.WithDeadline(s.ctx, s.deadline(a, r))
	s.active[d.TransferID] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer cancel()
		partial := ""
		defer func() {
			if recover() != nil {
				s.finishProducer(d.TransferID, partial, 0, "", failure("unavailable"))
			}
		}()
		lease, e := freshID()
		if e != nil {
			s.finishProducer(d.TransferID, "", 0, "", failure("unavailable"))
			return
		}
		partial = d.TransferID + ".partial." + lease
		file, e := s.privateFile(partial)
		if file != nil {
			defer file.Close()
		}
		if e != nil {
			s.finishProducer(d.TransferID, partial, 0, "", e)
			return
		}
		input, e := produce(admitted)
		if input != nil {
			defer input.Close()
		}
		var size int64
		var hash string
		if e == nil && input == nil {
			e = failure("unavailable")
		}
		if e == nil {
			size, hash, e = digestReader(admitted, file, input, b.MaxFileBytes)
			input.Close()
			if size > b.MaxFileBytes {
				e = failure("too_large")
			}
		}
		if e == nil {
			e = file.Sync()
		}
		if closeErr := file.Close(); e == nil {
			e = closeErr
		}
		if e == nil {
			e = admitted.Err()
		}
		s.finishProducer(d.TransferID, partial, size, hash, e)
	}()
	return d, nil
}
func (s *Store) finishProducer(id, partial string, size int64, digest string, producerError error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
	if partial != "" {
		defer s.root.Remove(partial)
	}
	r, e := s.load(id)
	if e != nil {
		return
	}
	if r.Descriptor.Status != "preparing" {
		_ = s.removeBytes(id)
		return
	}
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		r.Descriptor.Status = "expired"
		r.Reserved = 0
		_ = saveRecord(s.db, r)
		_ = s.removeBytes(id)
		return
	}
	if producerError != nil || ValidateDigest(digest) != nil {
		code := "unavailable"
		if v, ok := producerError.(*StoreError); ok && v.Code == "too_large" {
			code = "too_large"
		}
		r.Descriptor.Status = "failed"
		r.Descriptor.Error = ptrError(canonicalError(code))
		r.Reserved = 0
		_ = saveRecord(s.db, r)
		return
	}
	if e = s.durableRename(partial, contentName(id)); e != nil {
		_ = s.root.Remove(contentName(id))
		r.Descriptor.Status = "failed"
		r.Descriptor.Error = ptrError(canonicalError("unavailable"))
		r.Reserved = 0
		_ = saveRecord(s.db, r)
		return
	}
	r.Descriptor.Status = "ready"
	r.Descriptor.SizeBytes = &size
	r.Descriptor.SHA256 = &digest
	r.Reserved = size
	if saveRecord(s.db, r) != nil {
		_ = s.root.Remove(contentName(id))
	}
}

// ConsumeOutcome describes the existing domain mutation's actual effect. A
// generic error or panic cannot establish that no provider effect occurred.
type ConsumeOutcome string

const (
	ConsumeSucceeded           ConsumeOutcome = "succeeded"
	ConsumeBeforeEffectFailure ConsumeOutcome = "before_effect_failure"
	ConsumeUncertain           ConsumeOutcome = "uncertain"
)

type UploadConsumer func(context.Context, io.Reader) (ConsumeOutcome, error)

func (s *Store) ConsumeUpload(ctx context.Context, a Access, id string, b OperationBinding, consume UploadConsumer) (Descriptor, error) {
	if consume == nil {
		return Descriptor{}, ErrInvalid
	}
	var e error
	b, e = normalizeBinding(b, s.limits.MaxFileBytes)
	if e != nil {
		return Descriptor{}, e
	}
	s.mu.Lock()
	r, e := s.owned(a, id)
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	if r.Descriptor.Direction != "upload" || !sameBinding(r.Binding, b) {
		s.mu.Unlock()
		return Descriptor{}, failure("not_found")
	}
	if s.now().Unix() >= r.Descriptor.ExpiresAt {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_expired")
	}
	if r.Descriptor.Status == "claimed" {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_in_use")
	}
	if _, busy := s.active[id]; busy {
		s.mu.Unlock()
		return Descriptor{}, failure("conflict")
	}
	if r.Descriptor.Status != "ready" {
		s.mu.Unlock()
		return Descriptor{}, failure("transfer_not_ready")
	}
	if *r.Descriptor.SizeBytes > b.MaxFileBytes {
		s.mu.Unlock()
		return Descriptor{}, failure("too_large")
	}
	file, e := s.openData(contentName(id))
	if e != nil {
		s.mu.Unlock()
		return Descriptor{}, e
	}
	r.Descriptor.Status = "claimed"
	if e = saveRecord(s.db, r); e != nil {
		file.Close()
		s.mu.Unlock()
		return Descriptor{}, e
	}
	admitted, cancel := context.WithDeadline(ctx, s.deadline(a, r))
	lease := &claimedReadLease{store: s, id: id, agent: r.AgentID, session: r.Session,
		binding: r.Binding, ctx: admitted, live: true, readers: make(map[*claimedReader]struct{})}
	callbackContext := context.WithValue(admitted, claimedReadKey{}, lease)
	stop := context.AfterFunc(admitted, func() { _ = file.Close() })
	s.active[id] = cancel
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	defer cancel()
	defer stop()
	defer file.Close()
	outcome, consumeErr := callConsumer(callbackContext, file, consume)
	// End all callback capabilities before finalization or an uncertain claim
	// persists. Canceling here also revokes contexts stripped with WithoutCancel.
	cancel()
	lease.revoke()
	if consumeErr != nil && outcome == ConsumeSucceeded {
		outcome = ConsumeUncertain
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.active, id)
	current, e := s.load(id)
	if e != nil {
		return Descriptor{}, e
	}
	if current.Descriptor.Status != "claimed" {
		return Descriptor{}, failure("conflict")
	}
	switch outcome {
	case ConsumeSucceeded:
		current.Descriptor.Status = "consumed"
		current.Reserved = 0
	case ConsumeBeforeEffectFailure:
		current.Descriptor.Status = "ready"
	case ConsumeUncertain:
	default:
		outcome = ConsumeUncertain
		consumeErr = failure("unavailable")
	}
	if e = saveRecord(s.db, current); e != nil {
		return Descriptor{}, e
	}
	if outcome == ConsumeSucceeded {
		if e = s.removeBytes(id); e != nil {
			return current.Descriptor, e
		}
	}
	if e = s.cleanupLocked(); e != nil {
		return current.Descriptor, e
	}
	if consumeErr != nil {
		return current.Descriptor, consumeErr
	}
	return current.Descriptor, nil
}
func callConsumer(ctx context.Context, input io.Reader, consume UploadConsumer) (outcome ConsumeOutcome, err error) {
	outcome = ConsumeUncertain
	defer func() {
		if recover() != nil {
			outcome = ConsumeUncertain
			err = failure("unavailable")
		}
	}()
	return consume(ctx, input)
}

// ReconcileUpload may be called only after the service's existing operation
// ledger proves the outcome of a previously uncertain provider mutation. It
// never reruns the provider effect and cannot release a currently running claim.
func (s *Store) ReconcileUpload(a Access, id string, b OperationBinding, outcome ConsumeOutcome) (Descriptor, error) {
	if outcome != ConsumeSucceeded && outcome != ConsumeBeforeEffectFailure {
		return Descriptor{}, ErrInvalid
	}
	var e error
	b, e = normalizeBinding(b, s.limits.MaxFileBytes)
	if e != nil {
		return Descriptor{}, e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, e := s.owned(a, id)
	if e != nil {
		return Descriptor{}, e
	}
	if r.Descriptor.Direction != "upload" || !sameBinding(r.Binding, b) {
		return Descriptor{}, failure("not_found")
	}
	if _, running := s.active[id]; running {
		return Descriptor{}, failure("transfer_in_use")
	}
	if r.Descriptor.Status != "claimed" {
		return Descriptor{}, failure("conflict")
	}
	if outcome == ConsumeSucceeded {
		r.Descriptor.Status = "consumed"
		r.Reserved = 0
	} else if r.ContentUnavailable {
		r.Descriptor.Status = "failed"
		r.Descriptor.Error = ptrError(canonicalError("unavailable"))
		r.Reserved = 0
	} else {
		r.Descriptor.Status = "ready"
	}
	if e = saveRecord(s.db, r); e != nil {
		return Descriptor{}, e
	}
	if outcome == ConsumeSucceeded {
		e = s.removeBytes(id)
	}
	return r.Descriptor, e
}
