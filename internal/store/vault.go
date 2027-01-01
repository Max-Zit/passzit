package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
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

// onTombstone renews the removal of an item from the same vault (there is
// one per item and vault).
const onTombstone = `ON CONFLICT (id, (COALESCE(vault_id, '00000000-0000-0000-0000-000000000000'::uuid))) DO UPDATE SET revision=EXCLUDED.revision, at=now()`

// tombstoneLife is how long removals are remembered; older clients sync in full.
const tombstoneLife = 90 * 24 * time.Hour

// cut shortens a text to at most n bytes, never inside a character.
func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "")
}

// revisionLock is the advisory lock of the revisions: writers hold it
// shared from their first revision to their commit (pz_rev in migration
// 014 has the same number).
const revisionLock = 8821337910

// syncLockWait is how long a sync waits for writers that did not commit
// yet, such as a large import (tests shorten it).
var syncLockWait = 5 * time.Second

// syncSlots bounds the syncs that wait for writers: each holds a database
// connection, and others must get one too.
var syncSlots = make(chan struct{}, 8)

// syncSnapshot begins the read of a sync: a snapshot and the revision up to
// which it is complete. settled is false when writers took too long; the
// snapshot is fine to read then, but its revision must not be handed out.
func (s *Store) syncSnapshot(ctx context.Context, c *pgxpool.Conn) (tx pgx.Tx, rev int64, settled bool, err error) {
	if _, err = c.Exec(ctx, `SELECT set_config('lock_timeout', $1, false)`, fmt.Sprintf("%dms", syncLockWait.Milliseconds())); err != nil {
		return nil, 0, false, err
	}
	_, lerr := c.Exec(ctx, `SELECT pg_advisory_lock($1)`, int64(revisionLock))
	settled = lerr == nil
	if _, err = c.Exec(ctx, `RESET lock_timeout`); err == nil {
		if lerr != nil {
			var pe *pgconn.PgError
			if !errors.As(lerr, &pe) || pe.Code != "55P03" { // lock_not_available
				return nil, 0, false, lerr
			}
		}
		if tx, err = c.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}); err == nil {
			err = tx.QueryRow(ctx, `SELECT last_value FROM revisions`).Scan(&rev)
		}
	}
	if settled {
		// the snapshot is taken: writers may go on. If this fails the
		// connection is broken, and the lock ends with it.
		var q interface {
			Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
		} = c
		if tx != nil {
			q = tx
		}
		if _, uerr := q.Exec(ctx, `SELECT pg_advisory_unlock($1)`, int64(revisionLock)); uerr != nil && err == nil {
			err = uerr
		}
	}
	return tx, rev, settled, err
}

// SyncData returns the vault data of a user, all of it (since 0) or what
// changed after revision since. The revision it returns is complete: no
// writer can later commit a change numbered at or below it.
func (s *Store) SyncData(ctx context.Context, userID, since int64) (*Sync, error) {
	select {
	case syncSlots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	var once sync.Once
	free := func() { once.Do(func() { <-syncSlots }) }
	defer free()
	c, err := s.db.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	tx, rev, settled, err := s.syncSnapshot(ctx, c)
	free()
	if err != nil {
		// never back into the pool with the lock held
		_ = c.Hijack().Close(context.WithoutCancel(ctx))
		return nil, err
	}
	defer c.Release()
	defer tx.Rollback(ctx)
	out := &Sync{Vaults: []VaultRef{}, Items: []Item{}, Folders: []Folder{}, Removed: []string{}, Revision: rev}
	if !settled {
		out.Revision = since // the next sync asks for the same changes again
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
// their time exactly, not only when the housekeeping removes them. A disabled
// account has none: a request of it may still be on its way.
func memberRights(ctx context.Context, tx pgx.Tx, vaultID string, userID int64, now time.Time) (string, error) {
	var r string
	var base *string
	var until, expires *time.Time
	err := tx.QueryRow(ctx, `SELECT m.rights, m.base_rights, m.rights_until, m.expires_at FROM vault_members m JOIN users u ON u.id=m.user_id AND NOT u.disabled
		WHERE m.vault_id=$1 AND m.user_id=$2`, vaultID, userID).Scan(&r, &base, &until, &expires)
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

// ErrItemQuota is returned when new item data would pass the limit.
var ErrItemQuota = errors.New("the storage for items is full")

// itemPool names what a vault v shares its limit with: the shared vaults one
// member made count together; a personal vault, and one whose maker left,
// counts alone. So nobody else can fill up a user's own vault.
const itemPool = `(CASE WHEN v.kind='shared' AND EXISTS(SELECT 1 FROM vault_members cm WHERE cm.vault_id=v.id AND cm.user_id=v.created_by) THEN 'by '||v.created_by ELSE v.id::text END)`

// itemSpace refuses add more bytes of item data in a vault when the limit of
// its pool (itemPool) is reached: a sync holds all vaults of a user in
// memory, so they must stay bounded. Changes that
// make an item smaller always go. Parallel saves may pass the limit by
// their own size.
func (s *Store) itemSpace(ctx context.Context, tx pgx.Tx, quota int64, vaultID string, add int64) error {
	if quota <= 0 || add <= 0 {
		return nil
	}
	var used int64
	// (a vault the maker left counts for the maker with what it held then,
	// see migration 020; for the people left in it, it counts alone)
	err := tx.QueryRow(ctx, `WITH me AS (SELECT `+itemPool+` AS pool, v.created_by FROM vaults v WHERE v.id=$1)
		SELECT (SELECT COALESCE(sum(octet_length(i.data)), 0) FROM items i WHERE i.vault_id IN (
			SELECT v.id FROM vaults v, me WHERE v.id=$1 OR (v.created_by=me.created_by AND `+itemPool+`=me.pool)))
		+ (SELECT COALESCE(sum(LEAST(v.maker_left_bytes, (SELECT COALESCE(sum(octet_length(i.data)), 0) FROM items i WHERE i.vault_id=v.id))), 0) FROM vaults v, me
			WHERE v.maker_left_bytes > 0 AND me.pool='by '||me.created_by AND v.created_by=me.created_by AND `+itemPool+`<>me.pool)`, vaultID).Scan(&used)
	if err != nil {
		return err
	}
	if used+add > quota {
		return ErrItemQuota
	}
	return nil
}

// makerLeft notes what a shared vault holds when its maker is among the users
// just taken out of it.
func makerLeft(ctx context.Context, tx pgx.Tx, vaultID string, users []int64) error {
	_, err := tx.Exec(ctx, `UPDATE vaults SET maker_left_bytes=(SELECT COALESCE(sum(octet_length(data)), 0) FROM items WHERE vault_id=$1)
		WHERE id=$1 AND kind='shared' AND created_by=ANY($2)`, vaultID, users)
	return err
}

// quota is the limit now. It is read before the transaction begins: inside,
// it would need a second connection of the pool.
func (s *Store) quota(ctx context.Context) int64 {
	if s.itemQuota == nil {
		return 0
	}
	return s.itemQuota(ctx)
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
	quota := s.quota(ctx)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	// the vault first: a change of its members or its key may be under way,
	// and the rights are those after it
	if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id=$1 FOR SHARE`, vaultID); err != nil {
		return 0, err
	}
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
		if err := s.itemSpace(ctx, tx, quota, vaultID, int64(len(data))); err != nil {
			return 0, err
		}
		err = tx.QueryRow(ctx, `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at) VALUES($1,$2,$3,pz_rev(),$4,$4) RETURNING revision`,
			id, vaultID, data, now).Scan(&rev)
		if isUnique(err) {
			return 0, ErrStale
		}
	} else {
		var old int64
		if err := tx.QueryRow(ctx, `SELECT octet_length(data) FROM items WHERE id=$1 AND vault_id=$2`, id, vaultID).Scan(&old); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return 0, err
		}
		if err := s.itemSpace(ctx, tx, quota, vaultID, int64(len(data))-old); err != nil {
			return 0, err
		}
		// The item stays in its vault (moving between vaults re-encrypts: later).
		err = tx.QueryRow(ctx, `UPDATE items SET data=$3, revision=pz_rev(), updated_at=$4 WHERE id=$1 AND vault_id=$2 AND revision=$5 RETURNING revision`,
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
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1`, id).Scan(&place.VaultID); err != nil {
		return 0, place, notFound(err)
	}
	// the vault before the item, as everywhere
	if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id=$1 FOR SHARE`, place.VaultID); err != nil {
		return 0, place, err
	}
	var cur string
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1 FOR UPDATE`, id).Scan(&cur); err != nil {
		return 0, ItemPlace{}, notFound(err)
	}
	if cur != place.VaultID {
		return 0, ItemPlace{}, ErrStale // moved meanwhile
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
	return s.itemAction(ctx, userID, id, `UPDATE items SET deleted_at=$2, revision=pz_rev() WHERE id=$1 AND deleted_at IS NULL RETURNING revision`)
}

// RestoreItem takes an item back from the trash.
func (s *Store) RestoreItem(ctx context.Context, userID int64, id string) (int64, ItemPlace, error) {
	return s.itemAction(ctx, userID, id, `UPDATE items SET deleted_at=NULL, updated_at=$2, revision=pz_rev() WHERE id=$1 AND deleted_at IS NOT NULL RETURNING revision`)
}

// PurgeItem deletes an item from the trash for good.
func (s *Store) PurgeItem(ctx context.Context, userID int64, id string) (int64, ItemPlace, error) {
	return s.itemAction(ctx, userID, id, `WITH d AS (DELETE FROM items WHERE id=$1 AND deleted_at IS NOT NULL AND $2::timestamptz IS NOT NULL RETURNING id, vault_id)
		INSERT INTO tombstones(id, kind, vault_id, revision) SELECT id, 'item', vault_id, pz_rev() FROM d
		`+onTombstone+` RETURNING revision`)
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
		err = tx.QueryRow(ctx, `INSERT INTO folders(id, user_id, data, revision, updated_at) VALUES($1,$2,$3,pz_rev(),$4) RETURNING revision`,
			id, userID, data, s.now()).Scan(&rev)
		if isUnique(err) {
			return 0, ErrStale
		}
	} else {
		err = tx.QueryRow(ctx, `UPDATE folders SET data=$3, revision=pz_rev(), updated_at=$4 WHERE id=$1 AND user_id=$2 AND revision=$5 RETURNING revision`,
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
		INSERT INTO tombstones(id, kind, user_id, revision) SELECT id, 'folder', $2, pz_rev() FROM d RETURNING revision`, id, userID).Scan(&rev)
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
func (s *Store) Housekeeping(ctx context.Context, trashBefore time.Time) (n int64, err error) {
	err = retryTx(ctx, func() error {
		n, err = s.housekeeping(ctx, trashBefore)
		return err
	})
	return n, err
}

func (s *Store) housekeeping(ctx context.Context, trashBefore time.Time) (int64, error) {
	tag, err := s.db.Exec(ctx, `WITH d AS (DELETE FROM items WHERE deleted_at < $1 RETURNING id, vault_id)
		INSERT INTO tombstones(id, kind, vault_id, revision) SELECT id, 'item', vault_id, pz_rev() FROM d
		`+onTombstone, trashBefore)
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
	quota := s.quota(ctx)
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
			// (the vault before the rights, as in PutItem)
			if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id=$1 FOR SHARE`, it.VaultID); err != nil {
				return 0, err
			}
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
			var add int64
			for _, x := range items {
				if x.VaultID == it.VaultID {
					add += int64(len(x.Data))
				}
			}
			if err := s.itemSpace(ctx, tx, quota, it.VaultID, add); err != nil {
				return 0, err
			}
			checked[it.VaultID] = true
		}
		err := tx.QueryRow(ctx, `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at) VALUES($1,$2,$3,pz_rev(),$4,$4) RETURNING revision`,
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
