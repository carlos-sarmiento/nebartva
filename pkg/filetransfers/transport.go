package filetransfers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// RequestSigner obtains a fresh attestation for one canonical request. An
// implementation must derive identity and audience from trusted configuration.
type RequestSigner func(context.Context, SignRequest) (SignResponse, error)

// TransferReleaser releases an owned transfer through the resource's
// files_release_transfer lifecycle tool.
type TransferReleaser func(ctx context.Context, transferID string) error

type Transport struct {
	Origin string
	Server string
	Sign   RequestSigner
	HTTP   *http.Client
	// Release, when set, releases a download's transfer as soon as its bytes
	// are verified and published, so its handle and bytes return at once
	// instead of after the 30-minute TTL.
	Release TransferReleaser
}

// DownloadResult reports what happened after a successful download. A
// release failure never fails the download: the transfer's TTL still cleans
// it up.
type DownloadResult struct {
	Released     bool
	ReleaseError error
}

// InterruptedDownload retains private verified-prefix bytes for an explicit
// resume. The path is local; error messages never include response bodies.
type InterruptedDownload struct {
	Path  string
	Cause error
}

func (e *InterruptedDownload) Error() string {
	return fmt.Sprintf("download incomplete; partial retained at %s: %v", e.Path, e.Cause)
}
func (e *InterruptedDownload) Unwrap() error { return e.Cause }

func (t *Transport) validate(d Descriptor, direction string) error {
	if t.Sign == nil || !validString(t.Server) || d.Validate(t.Origin) != nil || d.Direction != direction || d.ExpiresAt <= time.Now().Unix() {
		return ErrInvalid
	}
	if d.SizeBytes == nil || d.SHA256 == nil {
		return ErrInvalid
	}
	return nil
}
func (t *Transport) request(ctx context.Context, d Descriptor, method, pathQuery, digest string, body io.Reader, size int64) (*http.Response, error) {
	if _, err := ParseRoute(method, pathQuery); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(5 * time.Minute)
	if expiry := time.Unix(d.ExpiresAt, 0); expiry.Before(deadline) {
		deadline = expiry
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	signing := SignRequest{Server: t.Server, Method: method, PathQuery: pathQuery, ContentType: ContentType, BodySHA256: digest}
	if err := signing.Validate("read_write"); err != nil {
		cancel()
		return nil, err
	}
	signature, err := t.Sign(ctx, signing)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("transfer signing failed")
	}
	if signature.URL != t.Origin+pathQuery || signature.HeaderName != "Nebartva-Request" || signature.Attestation == "" || signature.ExpiresAt <= time.Now().Unix() || signature.ExpiresAt > time.Now().Add(30*time.Second).Unix()+1 {
		cancel()
		return nil, ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, method, signature.URL, body)
	if err != nil {
		cancel()
		return nil, ErrInvalid
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", ContentType)
	req.Header.Set("Nebartva-Request", signature.Attestation)
	hc := http.Client{Timeout: 5 * time.Minute}
	if t.HTTP != nil {
		hc = *t.HTTP
	}
	// Agent requests must never acquire ambient browser cookies.
	hc.Jar = nil
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	response, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("transfer request failed")
	}
	response.Body = &cancelBody{ReadCloser: response.Body, cancel: cancel}
	if response.StatusCode != http.StatusOK {
		response.Body.Close()
		return nil, fmt.Errorf("transfer returned HTTP %d", response.StatusCode)
	}
	return response, nil
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelBody) Close() error { err := b.ReadCloser.Close(); b.cancel(); return err }

func (t *Transport) receiveDescriptor(resp *http.Response, expected Descriptor) (Descriptor, error) {
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024+1))
	if err != nil {
		return Descriptor{}, fmt.Errorf("cannot read transfer response")
	}
	actual, err := ParseDescriptor(data, t.Origin)
	if err != nil || actual.TransferID != expected.TransferID || actual.ServiceID != expected.ServiceID || actual.Direction != expected.Direction || actual.Filename != expected.Filename || actual.MIMEType != expected.MIMEType || actual.ExpiresAt != expected.ExpiresAt || actual.SizeBytes == nil || *actual.SizeBytes != *expected.SizeBytes || actual.SHA256 == nil || *actual.SHA256 != *expected.SHA256 {
		return Descriptor{}, ErrInvalid
	}
	return actual, nil
}

// Upload snapshots source before hashing/signing, so subsequent source changes
// cannot change the admitted bytes. Only the private immutable snapshot is sent.
func (t *Transport) Upload(ctx context.Context, d Descriptor, source string) (Descriptor, error) {
	if err := t.validate(d, "upload"); err != nil {
		return Descriptor{}, err
	}
	if d.Status != "reserved" && d.Status != "ready" {
		return Descriptor{}, ErrInvalid
	}
	input, err := os.Open(source)
	if err != nil {
		return Descriptor{}, fmt.Errorf("cannot open upload source")
	}
	defer input.Close()
	info, err := input.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != *d.SizeBytes {
		return Descriptor{}, ErrInvalid
	}
	snapshot, err := os.CreateTemp("", "nebartva-upload-*")
	if err != nil {
		return Descriptor{}, fmt.Errorf("cannot create upload snapshot")
	}
	defer os.Remove(snapshot.Name())
	defer snapshot.Close()
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(snapshot, hash), io.LimitReader(input, *d.SizeBytes+1))
	if err != nil || size != *d.SizeBytes || base64.RawURLEncoding.EncodeToString(hash.Sum(nil)) != *d.SHA256 {
		return Descriptor{}, fmt.Errorf("upload source does not match reserved size and digest")
	}
	path := "/mcp/transfers/" + d.TransferID
	if size <= ChunkSize {
		resp, err := t.request(ctx, d, "PUT", path+"/content", *d.SHA256, io.NewSectionReader(snapshot, 0, size), size)
		if err != nil {
			return Descriptor{}, err
		}
		result, err := t.receiveDescriptor(resp, d)
		if err != nil {
			return result, err
		}
		if result.Status != "ready" {
			return result, ErrInvalid
		}
		return result, nil
	}
	for offset, index := int64(0), int64(0); offset < size; index++ {
		count := min(ChunkSize, size-offset)
		hash := sha256.New()
		if _, err = io.Copy(hash, io.NewSectionReader(snapshot, offset, count)); err != nil {
			return Descriptor{}, fmt.Errorf("cannot hash upload snapshot")
		}
		digest := base64.RawURLEncoding.EncodeToString(hash.Sum(nil))
		resp, err := t.request(ctx, d, "PUT", path+"/chunks/"+strconv.FormatInt(index, 10), digest, io.NewSectionReader(snapshot, offset, count), count)
		if err != nil {
			return Descriptor{}, err
		}
		result, err := t.receiveDescriptor(resp, d)
		if err != nil {
			return Descriptor{}, err
		}
		if result.Status != "reserved" && result.Status != "ready" {
			return Descriptor{}, ErrInvalid
		}
		offset += count
	}
	resp, err := t.request(ctx, d, "POST", path+"/complete", Digest(nil), nil, 0)
	if err != nil {
		return Descriptor{}, err
	}
	result, err := t.receiveDescriptor(resp, d)
	if err != nil {
		return result, err
	}
	if result.Status != "ready" {
		return result, ErrInvalid
	}
	return result, nil
}

type DownloadOptions struct {
	Overwrite  bool
	ResumeFrom string
}

// Download publishes only a complete verified file and then releases the
// transfer when Release is set (see DownloadFile). On interruption it retains
// a private partial and leaves the destination untouched. It never follows a
// redirect.
func (t *Transport) Download(ctx context.Context, d Descriptor, destination string, options DownloadOptions) error {
	_, err := t.DownloadFile(ctx, d, destination, options)
	return err
}

// DownloadFile is Download with the release outcome. The transfer is released
// only after every byte is received, the whole-file digest is verified, and
// the file is published; an interrupted or mismatched download keeps its
// transfer for a resume.
func (t *Transport) DownloadFile(ctx context.Context, d Descriptor, destination string, options DownloadOptions) (DownloadResult, error) {
	if err := t.download(ctx, d, destination, options); err != nil {
		return DownloadResult{}, err
	}
	if t.Release == nil {
		return DownloadResult{}, nil
	}
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := t.Release(releaseCtx, d.TransferID); err != nil {
		return DownloadResult{ReleaseError: err}, nil
	}
	return DownloadResult{Released: true}, nil
}

func (t *Transport) download(ctx context.Context, d Descriptor, destination string, options DownloadOptions) (retErr error) {
	if err := t.validate(d, "download"); err != nil {
		return err
	}
	if d.Status != "ready" {
		return ErrInvalid
	}
	if !options.Overwrite {
		if _, err := os.Lstat(destination); err == nil {
			return fmt.Errorf("destination already exists")
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("cannot inspect destination")
		}
	}
	output, err := os.CreateTemp(filepath.Dir(destination), ".nebartva-download-*")
	if err != nil {
		return fmt.Errorf("cannot create private download file")
	}
	keep := false
	defer func() {
		output.Close()
		if !keep {
			os.Remove(output.Name())
		}
	}()
	hash := sha256.New()
	var offset int64
	if options.ResumeFrom != "" {
		info, err := os.Lstat(options.ResumeFrom)
		if err != nil || !info.Mode().IsRegular() || info.Size() > *d.SizeBytes {
			return ErrInvalid
		}
		partial, err := os.Open(options.ResumeFrom)
		if err != nil {
			return fmt.Errorf("cannot open resume file")
		}
		opened, err := partial.Stat()
		if err != nil || !os.SameFile(info, opened) {
			partial.Close()
			return ErrInvalid
		}
		offset, err = io.Copy(io.MultiWriter(output, hash), io.LimitReader(partial, *d.SizeBytes+1))
		partial.Close()
		if err != nil || offset != info.Size() {
			return fmt.Errorf("resume file changed during snapshot")
		}
	}
	fail := func(err error) error {
		if syncErr := output.Sync(); syncErr != nil {
			return fmt.Errorf("cannot retain download partial")
		}
		keep = true
		return &InterruptedDownload{Path: output.Name(), Cause: err}
	}
	// Empty files still require an authorized GET; local metadata is no authority.
	if *d.SizeBytes == 0 {
		resp, err := t.request(ctx, d, "GET", "/mcp/transfers/"+d.TransferID+"/content", Digest(nil), nil, 0)
		if err != nil {
			return fail(err)
		}
		n, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 1))
		resp.Body.Close()
		if readErr != nil || n != 0 {
			return fmt.Errorf("download length mismatch")
		}
	}
	for offset < *d.SizeBytes {
		count := min(ChunkSize, *d.SizeBytes-offset)
		path := "/mcp/transfers/" + d.TransferID + "/content"
		if *d.SizeBytes > ChunkSize || offset > 0 {
			path += "?offset=" + strconv.FormatInt(offset, 10) + "&length=" + strconv.FormatInt(count, 10)
		}
		resp, err := t.request(ctx, d, "GET", path, Digest(nil), nil, 0)
		if err != nil {
			return fail(err)
		}
		// Copy exactly this signed interval; an excess byte invalidates the response.
		n, readErr := io.Copy(io.MultiWriter(output, hash), io.LimitReader(resp.Body, count+1))
		resp.Body.Close()
		if n > count {
			return fmt.Errorf("download length mismatch")
		}
		offset += n
		if readErr != nil || n != count {
			return fail(fmt.Errorf("download interrupted"))
		}
	}
	if offset != *d.SizeBytes || base64.RawURLEncoding.EncodeToString(hash.Sum(nil)) != *d.SHA256 {
		return fmt.Errorf("download digest mismatch")
	}
	if err := output.Sync(); err != nil {
		return fmt.Errorf("cannot sync download")
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("cannot close download")
	}
	if options.Overwrite {
		if err := os.Rename(output.Name(), destination); err != nil {
			return fmt.Errorf("cannot publish download")
		}
	} else {
		if err := os.Link(output.Name(), destination); err != nil {
			return fmt.Errorf("cannot publish download without replacing destination")
		}
		os.Remove(output.Name())
	}
	return nil
}
