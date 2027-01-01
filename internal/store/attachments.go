package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// ErrQuota is returned when a file would exceed the storage of a user.
var ErrQuota = errors.New("no space left for files")

// itemAccess checks that the user may open an item and reports whether
// the user may change it.
func (s *Store) itemAccess(ctx context.Context, userID int64, itemID string) (bool, error) {
	if !ValidID(itemID) {
		return false, ErrNotFound
	}
	var rights string
	err := s.db.QueryRow(ctx, `SELECT (CASE WHEN m.rights_until <= $3 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END)
		FROM items i JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3)
		JOIN users u ON u.id=m.user_id AND NOT u.disabled WHERE i.id=$1`, itemID, userID, s.now()).Scan(&rights)
	if err != nil {
		return false, notFound(err)
	}
	return canEdit(rights), nil
}

// storageUsedSQL is what a user stores: files of items and secret links.
// Files of a deleted user stay on shared items without an owner (migration
// 011) and count toward nobody. Files the user uploaded to a vault they
// left still count: otherwise leaving would free the quota again and again
// (a manager of that vault can delete them).
const storageUsedSQL = `SELECT COALESCE((SELECT sum(size) FROM attachments WHERE owner_id=$1), 0) + COALESCE((SELECT sum(length(data)) FROM sends WHERE owner_id=$1), 0)`

// lockStorage serialises the changes of one user's storage (the check of
// the limit and the insert), so parallel uploads cannot pass it together. An
// account disabled meanwhile stores nothing more (ErrNotFound).
func lockStorage(ctx context.Context, tx pgx.Tx, userID int64) (int64, error) {
	var id int64
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, userID).Scan(&id); err != nil {
		return 0, notFound(err)
	}
	var used int64
	err := tx.QueryRow(ctx, storageUsedSQL, userID).Scan(&used)
	return used, err
}

// PutAttachment stores a sealed file of an item. maxSize limits one file,
// quota all files (and secret links) of the user.
func (s *Store) PutAttachment(ctx context.Context, userID int64, itemID, id string, data []byte, maxSize, quota int64) error {
	if !ValidID(id) {
		return errors.New("invalid id")
	}
	if len(data) < 1+12+16 || data[0] != 1 {
		return errors.New("invalid file")
	}
	if int64(len(data)) > maxSize {
		return errors.New("the file is too large")
	}
	edit, err := s.itemAccess(ctx, userID, itemID)
	if err != nil {
		return err
	}
	if !edit {
		return ErrForbidden
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	used, err := lockStorage(ctx, tx, userID)
	if err != nil {
		return err
	}
	if used+int64(len(data)) > quota {
		return ErrQuota
	}
	_, err = tx.Exec(ctx, `INSERT INTO attachments(id, item_id, owner_id, size, data) VALUES($1,$2,$3,$4,$5)`, id, itemID, userID, len(data), data)
	if isUnique(err) {
		return ErrStale
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Attachment returns a sealed file the user may read.
func (s *Store) Attachment(ctx context.Context, userID int64, id string) ([]byte, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	var data []byte
	err := s.db.QueryRow(ctx, `SELECT a.data FROM attachments a JOIN items i ON i.id=a.item_id
		JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3) WHERE a.id=$1`, id, userID, s.now()).Scan(&data)
	return data, notFound(err)
}

// DeleteAttachment removes a file of an item the user may change. item is
// the item the user removes it from: a file of another one stays ("" from
// a page of before 0.9.16: not checked).
//
// It tells the item and vault the file was in; shared is false for a
// personal vault.
func (s *Store) DeleteAttachment(ctx context.Context, userID int64, id, item string) (itemID, vaultID string, shared bool, err error) {
	if !ValidID(id) {
		return "", "", false, ErrNotFound
	}
	err = s.db.QueryRow(ctx, `DELETE FROM attachments a USING items i, vault_members m, vaults v
		WHERE v.id=i.vault_id AND a.id=$1 AND ($4='' OR a.item_id::text=$4) AND i.id=a.item_id AND m.vault_id=i.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3)
		AND (CASE WHEN m.rights_until <= $3 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END) IN ('edit','manage')
		RETURNING i.id::text, v.id::text, v.kind='shared'`, id, userID, s.now(), item).Scan(&itemID, &vaultID, &shared)
	return itemID, vaultID, shared, notFound(err)
}

// StorageUsed is the size of all files and secret links of a user.
func (s *Store) StorageUsed(ctx context.Context, userID int64) (int64, error) {
	var used int64
	err := s.db.QueryRow(ctx, storageUsedSQL, userID).Scan(&used)
	return used, err
}
