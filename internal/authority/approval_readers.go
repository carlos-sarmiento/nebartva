package authority

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// approvalReaderTokenBytes is the entropy of a generated reader credential.
// 48 bytes encode to 64 URL-safe characters, inside the 32–4096 character
// bounds every reader credential must meet.
const approvalReaderTokenBytes = 48

var (
	ErrInvalidApprovalReaderID          = errors.New("invalid_reader_id")
	ErrInvalidApprovalReaderDescription = errors.New("invalid_reader_description")
)

// MaxApprovalReaderDescription bounds a reader's description, in characters.
const MaxApprovalReaderDescription = 200

// approvalReaderDescription trims a description and refuses one that is too
// long or holds control characters, so it stays a single display line.
func approvalReaderDescription(value string) (string, error) {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > MaxApprovalReaderDescription || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return "", ErrInvalidApprovalReaderDescription
	}
	return value, nil
}

// ApprovalReaderView is one reader as the operator UI shows it. LastReadAt is
// the last successful feed read since this process started; it is kept in
// memory so the feed stays SELECT-only.
type ApprovalReaderView struct {
	ID             string     `json:"id"`
	Description    string     `json:"description"`
	Enabled        bool       `json:"enabled"`
	CreatedAt      time.Time  `json:"created_at"`
	UpdatedAt      time.Time  `json:"updated_at"`
	TokenRotatedAt time.Time  `json:"token_rotated_at"`
	LastReadAt     *time.Time `json:"last_read_at,omitempty"`
}

func (a *Authority) ApprovalReaders(ctx context.Context) ([]ApprovalReaderView, error) {
	readers, err := a.store.ApprovalReaders(ctx)
	if err != nil {
		return nil, err
	}
	a.readerReadsMu.Lock()
	defer a.readerReadsMu.Unlock()
	views := make([]ApprovalReaderView, 0, len(readers))
	for _, reader := range readers {
		view := ApprovalReaderView{ID: reader.ID, Description: reader.Description, Enabled: reader.Enabled, CreatedAt: reader.CreatedAt, UpdatedAt: reader.UpdatedAt, TokenRotatedAt: reader.TokenRotatedAt}
		if read, ok := a.readerReads[reader.ID]; ok {
			read := read
			view.LastReadAt = &read
		}
		views = append(views, view)
	}
	return views, nil
}

// AuthenticateApprovalReader resolves a feed credential to its enabled
// reader and records the read time.
func (a *Authority) AuthenticateApprovalReader(ctx context.Context, token string) (string, error) {
	id, err := a.store.AuthenticateApprovalReader(ctx, token)
	if err != nil {
		return "", err
	}
	a.readerReadsMu.Lock()
	if a.readerReads == nil {
		a.readerReads = map[string]time.Time{}
	}
	a.readerReads[id] = a.now().UTC()
	a.readerReadsMu.Unlock()
	return id, nil
}

// CreateApprovalReader registers a reader and returns its new credential,
// which is never stored or shown again.
func (a *Authority) CreateApprovalReader(ctx context.Context, id, description, actor string) (string, error) {
	if !registrationID.MatchString(id) {
		return "", ErrInvalidApprovalReaderID
	}
	description, err := approvalReaderDescription(description)
	if err != nil {
		return "", err
	}
	token, err := newApprovalReaderToken()
	if err != nil {
		return "", err
	}
	if err := a.store.CreateApprovalReader(ctx, id, description, token, actor, a.now()); err != nil {
		return "", err
	}
	return token, nil
}

// RotateApprovalReader replaces a reader's credential and returns the new
// one. The old credential stops working immediately.
func (a *Authority) RotateApprovalReader(ctx context.Context, id, actor string) (string, error) {
	token, err := newApprovalReaderToken()
	if err != nil {
		return "", err
	}
	if err := a.store.RotateApprovalReader(ctx, id, token, actor, a.now()); err != nil {
		return "", err
	}
	a.forgetReaderRead(id)
	return token, nil
}

func (a *Authority) SetApprovalReaderEnabled(ctx context.Context, id string, enabled bool, actor string) error {
	return a.store.SetApprovalReaderEnabled(ctx, id, enabled, actor, a.now())
}

func (a *Authority) SetApprovalReaderDescription(ctx context.Context, id, description, actor string) error {
	description, err := approvalReaderDescription(description)
	if err != nil {
		return err
	}
	return a.store.SetApprovalReaderDescription(ctx, id, description, actor, a.now())
}

func (a *Authority) DeleteApprovalReader(ctx context.Context, id, actor string) error {
	if err := a.store.DeleteApprovalReader(ctx, id, actor, a.now()); err != nil {
		return err
	}
	a.forgetReaderRead(id)
	return nil
}

func (a *Authority) forgetReaderRead(id string) {
	a.readerReadsMu.Lock()
	delete(a.readerReads, id)
	a.readerReadsMu.Unlock()
}

func newApprovalReaderToken() (string, error) {
	raw := make([]byte, approvalReaderTokenBytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
