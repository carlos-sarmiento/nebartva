package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/carlos-sarmiento/nebartva/internal/config"
)

// Approval readers are durable operator registrations. Each holds only the
// SHA-256 hash of its feed credential; the credential itself is shown to the
// operator once, when it is generated.
var (
	ErrApprovalReaderExists = errors.New("approval_reader_exists")
	ErrCredentialReused     = errors.New("credential_reused")
)

// approvalReaderImportKind marks that the YAML approval_readers map no longer
// owns any reader. It is recorded by the first startup that imports at least
// one YAML reader, and by the first operator change to the reader registry.
const approvalReaderImportKind = "approval_reader"

type ApprovalReader struct {
	ID             string
	Description    string
	Enabled        bool
	CreatedAt      time.Time
	UpdatedAt      time.Time
	TokenRotatedAt time.Time
}

// ApprovalReaders lists every reader in ID order.
func (s *Store) ApprovalReaders(ctx context.Context) ([]ApprovalReader, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id,description,enabled,created_at,updated_at,token_rotated_at FROM approval_readers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	readers := []ApprovalReader{}
	for rows.Next() {
		var reader ApprovalReader
		var created, updated, rotated int64
		if err := rows.Scan(&reader.ID, &reader.Description, &reader.Enabled, &created, &updated, &rotated); err != nil {
			return nil, err
		}
		reader.CreatedAt, reader.UpdatedAt, reader.TokenRotatedAt = time.Unix(created, 0).UTC(), time.Unix(updated, 0).UTC(), time.Unix(rotated, 0).UTC()
		readers = append(readers, reader)
	}
	return readers, rows.Err()
}

// AuthenticateApprovalReader returns the ID of the enabled reader that owns
// token. A token that matches no enabled reader returns ErrNotFound.
func (s *Store) AuthenticateApprovalReader(ctx context.Context, token string) (string, error) {
	if token == "" {
		return "", ErrNotFound
	}
	var id string
	err := s.db.QueryRowContext(ctx, `SELECT id FROM approval_readers WHERE token_hash=? AND enabled=1`, tokenHash(token)).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return id, err
}

// CreateApprovalReader registers a new, enabled reader holding token.
func (s *Store) CreateApprovalReader(ctx context.Context, id, description, token, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hash := tokenHash(token)
	if err := approvalReaderCredentialFreeTx(ctx, tx, hash, ""); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `INSERT INTO approval_readers(id,description,token_hash,enabled,created_at,updated_at,token_rotated_at) VALUES(?,?,?,1,?,?,?) ON CONFLICT(id) DO NOTHING`, id, description, hash, now.Unix(), now.Unix(), now.Unix())
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrApprovalReaderExists
	}
	if err := markApprovalReadersImportedTx(ctx, tx); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "approval_reader.created", "human", actor, "approval_reader", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

// RotateApprovalReader replaces the reader's credential. The previous
// credential stops working when the transaction commits.
func (s *Store) RotateApprovalReader(ctx context.Context, id, token, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	hash := tokenHash(token)
	if err := approvalReaderCredentialFreeTx(ctx, tx, hash, id); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `UPDATE approval_readers SET token_hash=?,token_rotated_at=?,updated_at=? WHERE id=?`, hash, now.Unix(), now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := markApprovalReadersImportedTx(ctx, tx); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "approval_reader.credential_rotated", "human", actor, "approval_reader", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

// SetApprovalReaderEnabled enables or disables a reader without changing its
// credential.
func (s *Store) SetApprovalReaderEnabled(ctx context.Context, id string, enabled bool, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE approval_readers SET enabled=?,updated_at=? WHERE id=?`, enabled, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := markApprovalReadersImportedTx(ctx, tx); err != nil {
		return err
	}
	event := "approval_reader.disabled"
	if enabled {
		event = "approval_reader.enabled"
	}
	if err := insertAuditTx(ctx, tx, now, event, "human", actor, "approval_reader", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

// SetApprovalReaderDescription replaces the operator's note about a reader.
// It is display text only and changes no access.
func (s *Store) SetApprovalReaderDescription(ctx context.Context, id, description, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `UPDATE approval_readers SET description=?,updated_at=? WHERE id=?`, description, now.Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := markApprovalReadersImportedTx(ctx, tx); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "approval_reader.description_changed", "human", actor, "approval_reader", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

// migrateApprovalReaderDescription adds approval_readers.description to a
// table created before it existed. It is idempotent and does not change the
// schema version, so an older image still starts on the same database.
func (s *Store) migrateApprovalReaderDescription(ctx context.Context) error {
	var found int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info('approval_readers') WHERE name='description'`).Scan(&found); err != nil {
		return fmt.Errorf("inspect sqlite approval_readers schema: %w", err)
	}
	if found == 0 {
		if _, err := s.db.ExecContext(ctx, `ALTER TABLE approval_readers ADD COLUMN description TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate sqlite approval_readers description: %w", err)
		}
	}
	return nil
}

// DeleteApprovalReader permanently removes a reader and its credential.
func (s *Store) DeleteApprovalReader(ctx context.Context, id, actor string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	result, err := tx.ExecContext(ctx, `DELETE FROM approval_readers WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return ErrNotFound
	}
	if err := markApprovalReadersImportedTx(ctx, tx); err != nil {
		return err
	}
	if err := insertAuditTx(ctx, tx, now, "approval_reader.deleted", "human", actor, "approval_reader", id, map[string]any{}); err != nil {
		return err
	}
	return tx.Commit()
}

func markApprovalReadersImportedTx(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO registry_imports(kind) VALUES(?)`, approvalReaderImportKind)
	return err
}

// approvalReaderCredentialFreeTx refuses a reader credential that is already
// a service, callback, or other reader credential. owner is the reader being
// rotated, whose own current hash does not count.
func approvalReaderCredentialFreeTx(ctx context.Context, tx *sql.Tx, hash, owner string) error {
	var used bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM service_tokens WHERE token_hash=?) OR EXISTS(SELECT 1 FROM services WHERE callback_token_hash=?) OR EXISTS(SELECT 1 FROM approval_readers WHERE token_hash=? AND id<>?)`, hash, hash, hash, owner).Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrCredentialReused
	}
	return nil
}

// serviceCredentialsFreeOfReadersTx refuses service and callback credentials
// that an approval reader already holds.
func serviceCredentialsFreeOfReadersTx(ctx context.Context, tx *sql.Tx, item config.ServiceConfig) error {
	for _, token := range append(append([]config.Secret{}, item.ServiceTokens...), item.ValidationCallbackToken) {
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM approval_readers WHERE token_hash=?)`, tokenHash(token.Value())).Scan(&used); err != nil {
			return err
		}
		if used {
			return ErrCredentialReused
		}
	}
	return nil
}

// importApprovalReadersTx copies the YAML approval_readers into the durable
// registry the first time a startup finds any, then records the import. After
// that, YAML readers are ignored and only operator changes apply, so stale
// YAML never recreates a deleted reader or restores a rotated credential. An
// empty YAML map records nothing.
func importApprovalReadersTx(ctx context.Context, tx *sql.Tx, readers config.ApprovalReaders, now time.Time) error {
	var imported bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM registry_imports WHERE kind=?)`, approvalReaderImportKind).Scan(&imported); err != nil {
		return err
	}
	if imported || len(readers) == 0 {
		return nil
	}
	for _, id := range readers.IDs() {
		hash := tokenHash(readers[id].Token.Value())
		if err := approvalReaderCredentialFreeTx(ctx, tx, hash, id); err != nil {
			return fmt.Errorf("approval reader %q: %w", id, err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO approval_readers(id,token_hash,enabled,created_at,updated_at,token_rotated_at) VALUES(?,?,1,?,?,?)`, id, hash, now.Unix(), now.Unix(), now.Unix()); err != nil {
			return fmt.Errorf("import approval reader %q: %w", id, err)
		}
		if err := insertAuditTx(ctx, tx, now, "approval_reader.imported", "configuration", "startup", "approval_reader", id, map[string]any{}); err != nil {
			return err
		}
	}
	return markApprovalReadersImportedTx(ctx, tx)
}
