package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Limits of vault data (sealed sizes).
const (
	MaxItemData   = 96 << 10 // one item (notes, fields, history)
	MaxFolderData = 1 << 10
	MaxItems      = 50_000 // per vault
	MaxFolders    = 1_000  // per user
)

// ErrStale is returned when a change is based on an older revision.
var ErrStale = errors.New("changed in the meantime")

// ErrStaleKey is returned when an item was sealed with an older key of its
// vault (a manager replaced the key in the meantime).
var ErrStaleKey = errors.New("the vault has a new key")

// ErrForbidden is returned for vaults the user is not a member of (or may
// not change).
var ErrForbidden = errors.New("not allowed")

// VaultRef is a vault as one member sees it.
type VaultRef struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	WrappedKey string `json:"wrapped_key"`
	Rights     string `json:"rights"`
	// Data is the sealed name of a shared vault.
	Data          string     `json:"data,omitempty"`
	KeyVersion    int        `json:"key_version"`
	NeedsRotation bool       `json:"needs_rotation,omitempty"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
}

// Item is a sealed item.
type Item struct {
	ID        string     `json:"id"`
	VaultID   string     `json:"vault_id"`
	Data      string     `json:"data"`
	Revision  int64      `json:"revision"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	DeletedAt *time.Time `json:"deleted_at,omitempty"`
}

// Folder is a sealed folder name.
type Folder struct {
	ID       string `json:"id"`
	Data     string `json:"data"`
	Revision int64  `json:"revision"`
}

// Sync is everything a client needs (or, with since > 0, what changed).
type Sync struct {
	Revision int64      `json:"revision"`
	Full     bool       `json:"full"`
	Vaults   []VaultRef `json:"vaults"`
	Items    []Item     `json:"items"`
	Folders  []Folder   `json:"folders"`
	// Removed lists ids of items and folders removed since the given revision.
	Removed []string `json:"removed"`
}

// tombstoneLife is how long removals are remembered; older clients sync in full.
const tombstoneLife = 90 * 24 * time.Hour

// SyncData returns the vault data of a user, all of it (since 0) or what
// changed after revision since.
func (s *Store) SyncData(ctx context.Context, userID, since int64) (*Sync, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	out := &Sync{Vaults: []VaultRef{}, Items: []Item{}, Folders: []Folder{}, Removed: []string{}}
	if err := tx.QueryRow(ctx, `SELECT last_value FROM revisions`).Scan(&out.Revision); err != nil {
		return nil, err
	}
	if since > 0 {
		// Removals older than what is remembered may be missing: full sync.
		var purgedBefore int64
		_ = s.GetSettingTx(ctx, tx, "tombstones_purged_upto", &purgedBefore)
		if since < purgedBefore {
			since = 0
		}
	}
	if since > 0 {
		// A vault gained, lost or with a new key: everything again.
		var changed bool
		if err := tx.QueryRow(ctx, `SELECT (SELECT revision FROM users WHERE id=$1) > $2`, userID, since).Scan(&changed); err != nil {
			return nil, err
		}
		if changed {
			since = 0
		}
	}
	out.Full = since == 0
	now := s.now()
	rows, err := tx.Query(ctx, `SELECT v.id::text, v.kind, m.wrapped_key, (CASE WHEN m.rights_until <= $2 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END),
		v.data, v.key_version, v.needs_rotation, m.expires_at
		FROM vault_members m JOIN vaults v ON v.id=m.vault_id WHERE m.user_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2) ORDER BY v.created_at`, userID, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v VaultRef
		if err := rows.Scan(&v.ID, &v.Kind, &v.WrappedKey, &v.Rights, &v.Data, &v.KeyVersion, &v.NeedsRotation, &v.ExpiresAt); err != nil {
			rows.Close()
			return nil, err
		}
		out.Vaults = append(out.Vaults, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT i.id::text, i.vault_id::text, i.data, i.revision, i.created_at, i.updated_at, i.deleted_at
		FROM items i JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $3)
		WHERE i.revision>$2 ORDER BY i.revision`, userID, since, now)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.VaultID, &it.Data, &it.Revision, &it.CreatedAt, &it.UpdatedAt, &it.DeletedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out.Items = append(out.Items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows, err = tx.Query(ctx, `SELECT id::text, data, revision FROM folders WHERE user_id=$1 AND revision>$2 ORDER BY revision`, userID, since)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f Folder
		if err := rows.Scan(&f.ID, &f.Data, &f.Revision); err != nil {
			rows.Close()
			return nil, err
		}
		out.Folders = append(out.Folders, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if since > 0 {
		rows, err = tx.Query(ctx, `SELECT id::text FROM tombstones WHERE revision>$2 AND (user_id=$1 OR vault_id IN (SELECT vault_id FROM vault_members WHERE user_id=$1 AND (expires_at IS NULL OR expires_at > $3)))`, userID, since, now)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return nil, err
			}
			out.Removed = append(out.Removed, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetSettingTx is GetSetting inside a transaction.
func (s *Store) GetSettingTx(ctx context.Context, tx pgx.Tx, key string, v any) error {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// memberRights returns the rights of a user in a vault at the time now
// (ErrForbidden if none). Time-limited access and temporary rights end at
// their time exactly, not only when the housekeeping removes them.
func memberRights(ctx context.Context, tx pgx.Tx, vaultID string, userID int64, now time.Time) (string, error) {
	var r string
	var base *string
	var until, expires *time.Time
	err := tx.QueryRow(ctx, `SELECT rights, base_rights, rights_until, expires_at FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, userID).Scan(&r, &base, &until, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrForbidden
	}
	if err != nil {
		return "", err
	}
	return effectiveRights(r, base, until, expires, now)
}

// effectiveRights applies the end of a membership and of temporary rights.
func effectiveRights(rights string, base *string, until, expires *time.Time, now time.Time) (string, error) {
	if expires != nil && !expires.After(now) {
		return "", ErrForbidden
	}
	if until != nil && !until.After(now) && base != nil {
		return *base, nil
	}
	return rights, nil
}

// The same in SQL, for a membership m and the time in $T (queries spell
// them out with their own parameter number):
//
//	valid:  (m.expires_at IS NULL OR m.expires_at > $T)
//	rights: (CASE WHEN m.rights_until <= $T THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END)
//
// A permanent manager has rights 'manage' with neither rights_until nor
// expires_at (and is not disabled); every shared vault keeps one.

func canEdit(rights string) bool { return rights == "edit" || rights == "manage" }

// checkKeyVersion refuses data sealed with an older key of the vault (the
// client names the key version it used). The vault row is locked against a
// concurrent key change, which counts and re-seals the items. Clients that
// send no version (older browser extensions) are not checked.
func checkKeyVersion(ctx context.Context, tx pgx.Tx, vaultID string, keyVersion *int) error {
	var cur int
	if err := tx.QueryRow(ctx, `SELECT key_version FROM vaults WHERE id=$1 FOR SHARE`, vaultID).Scan(&cur); err != nil {
		return notFound(err)
	}
	if keyVersion != nil && *keyVersion != cur {
		return ErrStaleKey
	}
	return nil
}

// PutItem creates (base 0) or replaces (base = the revision the client
// changed) an item and returns its new revision. keyVersion is the vault
// key the data is sealed with (nil: not checked).
func (s *Store) PutItem(ctx context.Context, userID int64, id, vaultID, data string, base int64, keyVersion *int) (int64, error) {
	if !ValidID(id) || !ValidID(vaultID) {
		return 0, errors.New("invalid id")
	}
	if !SealedOK(data, MaxItemData) {
		return 0, errors.New("invalid or too large item")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	r, err := memberRights(ctx, tx, vaultID, userID, s.now())
	if err != nil {
		return 0, err
	}
	if !canEdit(r) {
		return 0, ErrForbidden
	}
	if err := checkKeyVersion(ctx, tx, vaultID, keyVersion); err != nil {
		return 0, err
	}
	now := s.now()
	var rev int64
	if base == 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM items WHERE vault_id=$1`, vaultID).Scan(&n); err != nil {
			return 0, err
		}
		if n >= MaxItems {
			return 0, errors.New("the vault is full")
		}
		err = tx.QueryRow(ctx, `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at) VALUES($1,$2,$3,nextval('revisions'),$4,$4) RETURNING revision`,
			id, vaultID, data, now).Scan(&rev)
		if isUnique(err) {
			return 0, ErrStale
		}
	} else {
		// The item stays in its vault (moving between vaults re-encrypts: later).
		err = tx.QueryRow(ctx, `UPDATE items SET data=$3, revision=nextval('revisions'), updated_at=$4 WHERE id=$1 AND vault_id=$2 AND revision=$5 RETURNING revision`,
			id, vaultID, data, now, base).Scan(&rev)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrStale
		}
	}
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit(ctx)
}

// ItemPlace tells where a changed item is (for the audit log of shared
// vaults).
type ItemPlace struct {
	VaultID string
	Shared  bool
}

// itemAction runs a change on one item the user may edit.
func (s *Store) itemAction(ctx context.Context, userID int64, id, q string, args ...any) (int64, ItemPlace, error) {
	var place ItemPlace
	if !ValidID(id) {
		return 0, place, ErrNotFound
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, place, err
	}
	defer tx.Rollback(ctx)
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1 FOR UPDATE`, id).Scan(&place.VaultID); err != nil {
		return 0, place, notFound(err)
	}
	r, err := memberRights(ctx, tx, place.VaultID, userID, s.now())
	if errors.Is(err, ErrForbidden) {
		return 0, ItemPlace{}, ErrNotFound // do not tell that the item exists
	}
	if err != nil {
		return 0, place, err
	}
	if !canEdit(r) {
		return 0, place, ErrForbidden
	}
	if err := tx.QueryRow(ctx, `SELECT kind='shared' FROM vaults WHERE id=$1`, place.VaultID).Scan(&place.Shared); err != nil {
		return 0, place, err
	}
	var rev int64
	err = tx.QueryRow(ctx, q, append([]any{id, s.now()}, args...)...).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, place, ErrStale
	}
	if err != nil {
		return 0, place, err
	}
	return rev, place, tx.Commit(ctx)
}

// TrashItem moves an item to the trash.
func (s *Store) TrashItem(ctx context.Context, userID int64, id string) (int64, ItemPlace, error) {
	return s.itemAction(ctx, userID, id, `UPDATE items SET deleted_at=$2, revision=nextval('revisions') WHERE id=$1 AND deleted_at IS NULL RETURNING revision`)
}

// RestoreItem takes an item back from the trash.
func (s *Store) RestoreItem(ctx context.Context, userID int64, id string) (int64, ItemPlace, error) {
	return s.itemAction(ctx, userID, id, `UPDATE items SET deleted_at=NULL, updated_at=$2, revision=nextval('revisions') WHERE id=$1 AND deleted_at IS NOT NULL RETURNING revision`)
}

// PurgeItem deletes an item from the trash for good.
func (s *Store) PurgeItem(ctx context.Context, userID int64, id string) (int64, ItemPlace, error) {
	return s.itemAction(ctx, userID, id, `WITH d AS (DELETE FROM items WHERE id=$1 AND deleted_at IS NOT NULL AND $2::timestamptz IS NOT NULL RETURNING id, vault_id)
		INSERT INTO tombstones(id, kind, vault_id, revision) SELECT id, 'item', vault_id, nextval('revisions') FROM d
		ON CONFLICT (id) DO UPDATE SET vault_id=EXCLUDED.vault_id, revision=EXCLUDED.revision, at=now() RETURNING revision`)
}

// PutFolder creates or renames a folder.
func (s *Store) PutFolder(ctx context.Context, userID int64, id, data string, base int64) (int64, error) {
	if !ValidID(id) {
		return 0, errors.New("invalid id")
	}
	if !SealedOK(data, MaxFolderData) {
		return 0, errors.New("invalid or too large folder")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var rev int64
	if base == 0 {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM folders WHERE user_id=$1`, userID).Scan(&n); err != nil {
			return 0, err
		}
		if n >= MaxFolders {
			return 0, errors.New("too many folders")
		}
		err = tx.QueryRow(ctx, `INSERT INTO folders(id, user_id, data, revision, updated_at) VALUES($1,$2,$3,nextval('revisions'),$4) RETURNING revision`,
			id, userID, data, s.now()).Scan(&rev)
		if isUnique(err) {
			return 0, ErrStale
		}
	} else {
		err = tx.QueryRow(ctx, `UPDATE folders SET data=$3, revision=nextval('revisions'), updated_at=$4 WHERE id=$1 AND user_id=$2 AND revision=$5 RETURNING revision`,
			id, userID, data, s.now(), base).Scan(&rev)
		if errors.Is(err, pgx.ErrNoRows) {
			return 0, ErrStale
		}
	}
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit(ctx)
}

// DeleteFolder removes a folder (its items stay; clients show them without folder).
func (s *Store) DeleteFolder(ctx context.Context, userID int64, id string) (int64, error) {
	if !ValidID(id) {
		return 0, ErrNotFound
	}
	var rev int64
	err := s.db.QueryRow(ctx, `WITH d AS (DELETE FROM folders WHERE id=$1 AND user_id=$2 RETURNING id)
		INSERT INTO tombstones(id, kind, user_id, revision) SELECT id, 'folder', $2, nextval('revisions') FROM d RETURNING revision`, id, userID).Scan(&rev)
	return rev, notFound(err)
}

// CurrentRevision is the newest revision visible to a user (cheap check
// whether a client must sync).
func (s *Store) CurrentRevision(ctx context.Context, userID int64) (int64, error) {
	var rev int64
	err := s.db.QueryRow(ctx, `SELECT GREATEST(
		(SELECT revision FROM users WHERE id=$1),
		COALESCE((SELECT max(i.revision) FROM items i JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2)), 0),
		COALESCE((SELECT max(revision) FROM folders WHERE user_id=$1), 0),
		COALESCE((SELECT max(revision) FROM tombstones WHERE user_id=$1 OR vault_id IN (SELECT vault_id FROM vault_members WHERE user_id=$1 AND (expires_at IS NULL OR expires_at > $2))), 0))`, userID, s.now()).Scan(&rev)
	return rev, err
}

// Housekeeping empties the trash (items deleted before trashBefore) and
// forgets old removals.
func (s *Store) Housekeeping(ctx context.Context, trashBefore time.Time) (int64, error) {
	tag, err := s.db.Exec(ctx, `WITH d AS (DELETE FROM items WHERE deleted_at < $1 RETURNING id, vault_id)
		INSERT INTO tombstones(id, kind, vault_id, revision) SELECT id, 'item', vault_id, nextval('revisions') FROM d
		ON CONFLICT (id) DO UPDATE SET vault_id=EXCLUDED.vault_id, revision=EXCLUDED.revision, at=now()`, trashBefore)
	if err != nil {
		return 0, err
	}
	var upto *int64
	err = s.db.QueryRow(ctx, `WITH d AS (DELETE FROM tombstones WHERE at < $1 RETURNING revision) SELECT max(revision) FROM d`, s.now().Add(-tombstoneLife)).Scan(&upto)
	if err != nil {
		return 0, err
	}
	if upto != nil {
		var cur int64
		_ = s.GetSetting(ctx, "tombstones_purged_upto", &cur)
		if *upto > cur {
			if err := s.SetSetting(ctx, "tombstones_purged_upto", *upto); err != nil {
				return 0, err
			}
		}
	}
	return tag.RowsAffected(), nil
}

// VaultStats counts items for the admin overview (no contents, of course).
type VaultStats struct {
	Users, Items, Trash int
}

// Stats counts users and items.
func (s *Store) Stats(ctx context.Context) (VaultStats, error) {
	var v VaultStats
	err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM items WHERE deleted_at IS NULL), (SELECT count(*) FROM items WHERE deleted_at IS NOT NULL)`).
		Scan(&v.Users, &v.Items, &v.Trash)
	return v, err
}

// NewItem is a new item of a batch (an import).
type NewItem struct {
	ID      string `json:"id"`
	VaultID string `json:"vault_id"`
	Data    string `json:"data"`
	// KeyVersion is the vault key the item is sealed with (optional).
	KeyVersion *int `json:"key_version,omitempty"`
}

// MaxBatch is the most items one batch may create.
const MaxBatch = 500

// PutItems creates many new items in one transaction (all or none) and
// returns the revision of the last one.
func (s *Store) PutItems(ctx context.Context, userID int64, items []NewItem) (int64, error) {
	if len(items) == 0 || len(items) > MaxBatch {
		return 0, errors.New("a batch holds 1–500 items")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	checked := map[string]bool{}
	now := s.now()
	var rev int64
	for _, it := range items {
		if !ValidID(it.ID) || !ValidID(it.VaultID) {
			return 0, errors.New("invalid id")
		}
		if !SealedOK(it.Data, MaxItemData) {
			return 0, errors.New("invalid or too large item")
		}
		if checked[it.VaultID] && it.KeyVersion != nil {
			if err := checkKeyVersion(ctx, tx, it.VaultID, it.KeyVersion); err != nil {
				return 0, err
			}
		}
		if !checked[it.VaultID] {
			r, err := memberRights(ctx, tx, it.VaultID, userID, now)
			if err != nil {
				return 0, err
			}
			if !canEdit(r) {
				return 0, ErrForbidden
			}
			if err := checkKeyVersion(ctx, tx, it.VaultID, it.KeyVersion); err != nil {
				return 0, err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM items WHERE vault_id=$1`, it.VaultID).Scan(&n); err != nil {
				return 0, err
			}
			if n+len(items) > MaxItems {
				return 0, errors.New("the vault is full")
			}
			checked[it.VaultID] = true
		}
		err := tx.QueryRow(ctx, `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at) VALUES($1,$2,$3,nextval('revisions'),$4,$4) RETURNING revision`,
			it.ID, it.VaultID, it.Data, now).Scan(&rev)
		if isUnique(err) {
			return 0, ErrStale
		}
		if err != nil {
			return 0, err
		}
	}
	return rev, tx.Commit(ctx)
}
