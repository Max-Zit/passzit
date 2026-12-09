package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Shared vaults. The server never sees a vault key: a manager's client
// seals it to the public key of every member. The server keeps who may do
// what (rights) and refuses changes without the right, but it cannot give
// anyone access by itself — a member always needs a key sealed by a
// manager.

// Rights in a vault, from least to most.
var Rights = []string{"use", "view", "edit", "manage"}

// ValidRights reports whether r is one of Rights.
func ValidRights(r string) bool {
	for _, x := range Rights {
		if x == r {
			return true
		}
	}
	return false
}

// MaxVaultName is the sealed size of a vault name.
const MaxVaultName = 1 << 10

// SealedToOK checks the format of a value sealed to a public key
// (ephemeral X25519 key ‖ sealed value).
func SealedToOK(s string, maxLen int) bool {
	if len(s) > maxLen || !b64urlRE.MatchString(s) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) >= 32+1+12+16 && raw[32] == vaultcrypto.Version
}

// ErrLastManager is returned when a change would leave a vault without a
// manager.
var ErrLastManager = errors.New("a vault needs at least one manager")

// touchUsers makes the clients of these users sync in full (they gained or
// lost a vault, or its key changed).
func touchUsers(ctx context.Context, tx pgx.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE users SET revision=nextval('revisions') WHERE id = ANY($1)`, ids)
	return err
}

func vaultMemberIDs(ctx context.Context, tx pgx.Tx, vaultID string) ([]int64, error) {
	rows, err := tx.Query(ctx, `SELECT user_id FROM vault_members WHERE vault_id=$1`, vaultID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// ErrOwnMembership is returned when a manager changes their own membership
// (or the rights of their own group while their rights are temporary):
// another manager must do it, so temporary rights cannot be made permanent
// by the one who holds them. Leaving a vault is RemoveMember.
var ErrOwnMembership = errors.New("you cannot change your own access; ask another manager of the vault")

// ErrLastManagerOfVault is returned when deleting or disabling a user would
// leave a shared vault without a permanent manager.
var ErrLastManagerOfVault = errors.New("this user is the last manager of a shared vault; make another member a manager of it first")

// OrphanError is returned when a group change would leave shared vaults
// without a permanent manager: Users manage them only through the group.
// Vault names are encrypted, so only their number is known here.
type OrphanError struct {
	Vaults int
	Users  []string
}

func (e *OrphanError) Error() string {
	return fmt.Sprintf("the change would leave %d shared vault(s) without a manager", e.Vaults)
}

// requireManage checks that a user manages a shared vault (at the time now).
func requireManage(ctx context.Context, tx pgx.Tx, vaultID string, userID int64, now time.Time) error {
	if !ValidID(vaultID) {
		return ErrNotFound
	}
	var kind string
	if err := tx.QueryRow(ctx, `SELECT kind FROM vaults WHERE id=$1 FOR UPDATE`, vaultID).Scan(&kind); err != nil {
		return notFound(err)
	}
	r, err := memberRights(ctx, tx, vaultID, userID, now)
	if errors.Is(err, ErrForbidden) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if kind != "shared" || r != "manage" {
		return ErrForbidden
	}
	return nil
}

// permanentManagers counts the managers of a vault whose rights are
// neither temporary nor time-limited (and who are not disabled).
func permanentManagers(ctx context.Context, tx pgx.Tx, vaultID string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM vault_members m JOIN users u ON u.id=m.user_id AND NOT u.disabled
		WHERE m.vault_id=$1 AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL`, vaultID).Scan(&n)
	return n, err
}

// keepManager refuses a change that took away the last permanent manager
// (before: their number before the change). A vault that had none already
// (from an older version) does not block changes that do not add one.
func keepManager(ctx context.Context, tx pgx.Tx, vaultID string, before int) error {
	if before == 0 {
		return nil
	}
	n, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastManager
	}
	return nil
}

// lastManagerOf counts the shared vaults with other members in which the
// user is the only permanent manager.
func lastManagerOf(ctx context.Context, tx pgx.Tx, userID int64) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.user_id=$1 AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL
		AND EXISTS (SELECT 1 FROM vault_members o WHERE o.vault_id=m.vault_id AND o.user_id<>$1)
		AND NOT EXISTS (SELECT 1 FROM vault_members o JOIN users ou ON ou.id=o.user_id AND NOT ou.disabled
			WHERE o.vault_id=m.vault_id AND o.user_id<>$1 AND o.rights='manage' AND o.rights_until IS NULL AND o.expires_at IS NULL)`, userID).Scan(&n)
	return n, err
}

// ManagesSharedVault reports whether a user manages at least one shared vault.
func (s *Store) ManagesSharedVault(ctx context.Context, userID int64) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.user_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2)
		AND (CASE WHEN m.rights_until <= $2 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END)='manage')`, userID, s.now()).Scan(&ok)
	return ok, err
}

// CreateVault makes a shared vault with its creator as manager.
func (s *Store) CreateVault(ctx context.Context, userID int64, id, data, wrappedKey string) error {
	if !ValidID(id) {
		return errors.New("invalid id")
	}
	if !SealedOK(data, MaxVaultName) || !SealedToOK(wrappedKey, 512) {
		return errors.New("invalid vault data")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM vault_members WHERE user_id=$1`, userID).Scan(&n); err != nil {
		return err
	}
	if n >= 500 {
		return errors.New("too many vaults")
	}
	_, err = tx.Exec(ctx, `INSERT INTO vaults(id, kind, data, created_by) VALUES($1,'shared',$2,$3)`, id, data, userID)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vault_members(vault_id, user_id, wrapped_key, rights, added_by) VALUES($1,$2,$3,'manage','creator')`, id, userID, wrappedKey); err != nil {
		return err
	}
	if err := touchUsers(ctx, tx, []int64{userID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RenameVault replaces the sealed name of a shared vault.
func (s *Store) RenameVault(ctx context.Context, userID int64, id, data string) error {
	if !SealedOK(data, MaxVaultName) {
		return errors.New("invalid vault data")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := requireManage(ctx, tx, id, userID, s.now()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE vaults SET data=$2, revision=nextval('revisions') WHERE id=$1`, id, data); err != nil {
		return err
	}
	ids, err := vaultMemberIDs(ctx, tx, id)
	if err != nil {
		return err
	}
	if err := touchUsers(ctx, tx, ids); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// DeleteVault removes a shared vault with all its items and files.
func (s *Store) DeleteVault(ctx context.Context, userID int64, id string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := requireManage(ctx, tx, id, userID, s.now()); err != nil {
		return err
	}
	ids, err := vaultMemberIDs(ctx, tx, id)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM vaults WHERE id=$1`, id); err != nil {
		return err
	}
	if err := touchUsers(ctx, tx, ids); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Member is a member of a shared vault as the vault's page shows it.
type Member struct {
	UserID      int64      `json:"user_id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Rights      string     `json:"rights"`
	GroupID     *int64     `json:"group_id,omitempty"`
	GroupName   string     `json:"group_name,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	PublicKey   string     `json:"public_key"`
	Disabled    bool       `json:"disabled"`
	// BaseRights come back at RightsUntil (temporary rights of an
	// approved request).
	BaseRights  string     `json:"base_rights,omitempty"`
	RightsUntil *time.Time `json:"rights_until,omitempty"`
}

// VaultMembers lists the members of a shared vault (for its members).
func (s *Store) VaultMembers(ctx context.Context, userID int64, vaultID string) ([]Member, error) {
	if !ValidID(vaultID) {
		return nil, ErrNotFound
	}
	var ok bool
	now := s.now()
	if err := s.db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_members WHERE vault_id=$1 AND user_id=$2 AND (expires_at IS NULL OR expires_at > $3))`, vaultID, userID, now).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	// rights in effect now; ended temporary rights and memberships are
	// shown as the housekeeping will leave them
	rows, err := s.db.Query(ctx, `SELECT u.id, u.email, u.display_name, (CASE WHEN m.rights_until <= $2 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END),
		m.group_id, COALESCE(g.name, ''), m.expires_at, u.public_key, u.disabled,
		(CASE WHEN m.rights_until <= $2 THEN '' ELSE COALESCE(m.base_rights, '') END), (CASE WHEN m.rights_until <= $2 THEN NULL ELSE m.rights_until END)
		FROM vault_members m JOIN users u ON u.id=m.user_id LEFT JOIN groups g ON g.id=m.group_id
		WHERE m.vault_id=$1 AND (m.expires_at IS NULL OR m.expires_at > $2) ORDER BY lower(u.email)`, vaultID, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Member, error) {
		var m Member
		err := r.Scan(&m.UserID, &m.Email, &m.DisplayName, &m.Rights, &m.GroupID, &m.GroupName, &m.ExpiresAt, &m.PublicKey, &m.Disabled, &m.BaseRights, &m.RightsUntil)
		return m, err
	})
}

// MemberChange adds a member or changes one. WrappedKey is needed for a
// new member (the vault key sealed to the member's public key).
type MemberChange struct {
	UserID     int64      `json:"user_id"`
	WrappedKey string     `json:"wrapped_key,omitempty"`
	Rights     string     `json:"rights"`
	GroupID    *int64     `json:"group_id,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
}

// PutMember adds a member to a shared vault or changes the rights or end
// of a membership. Through a group, the rights come from the group's grant.
func (s *Store) PutMember(ctx context.Context, actor int64, actorName, vaultID string, c MemberChange) (bool, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	if err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
		return false, err
	}
	if c.UserID == actor {
		return false, ErrOwnMembership
	}
	before, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return false, err
	}
	var disabled bool
	if err := tx.QueryRow(ctx, `SELECT disabled FROM users WHERE id=$1`, c.UserID).Scan(&disabled); err != nil {
		return false, notFound(err)
	}
	if c.GroupID != nil {
		err := tx.QueryRow(ctx, `SELECT vg.rights FROM vault_groups vg JOIN group_members gm ON gm.group_id=vg.group_id AND gm.user_id=$3
			WHERE vg.vault_id=$1 AND vg.group_id=$2`, vaultID, *c.GroupID, c.UserID).Scan(&c.Rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return false, errors.New("the user is not in a group of this vault")
		}
		if err != nil {
			return false, err
		}
	}
	if !ValidRights(c.Rights) {
		return false, errors.New("unknown rights")
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(s.now()) {
		return false, errors.New("the end of the access must be in the future")
	}
	var cur string
	err = tx.QueryRow(ctx, `SELECT rights FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, c.UserID).Scan(&cur)
	added := false
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if disabled {
			return false, errors.New("the user is disabled")
		}
		if !SealedToOK(c.WrappedKey, 512) {
			return false, errors.New("the vault key for the new member is missing")
		}
		_, err = tx.Exec(ctx, `INSERT INTO vault_members(vault_id, user_id, wrapped_key, rights, group_id, expires_at, added_by) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			vaultID, c.UserID, c.WrappedKey, c.Rights, c.GroupID, c.ExpiresAt, actorName)
		added = true
	case err != nil:
		return false, err
	default:
		_, err = tx.Exec(ctx, `UPDATE vault_members SET rights=$3, expires_at=$4, base_rights=NULL, rights_until=NULL, revision=nextval('revisions') WHERE vault_id=$1 AND user_id=$2`,
			vaultID, c.UserID, c.Rights, c.ExpiresAt)
	}
	if err != nil {
		return false, err
	}
	// fewer rights or an end for the last permanent manager
	if err := keepManager(ctx, tx, vaultID, before); err != nil {
		return false, err
	}
	if err := touchUsers(ctx, tx, []int64{c.UserID}); err != nil {
		return false, err
	}
	return added, tx.Commit(ctx)
}

// RemoveMember takes a member out of a shared vault (a member may also
// leave). The vault is marked for a new key: the member knew the old one.
func (s *Store) RemoveMember(ctx context.Context, actor int64, vaultID string, userID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if actor != userID {
		if err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
			return err
		}
	} else if !ValidID(vaultID) {
		return ErrNotFound
	}
	var kind string
	if err := tx.QueryRow(ctx, `SELECT kind FROM vaults WHERE id=$1`, vaultID).Scan(&kind); err != nil {
		return notFound(err)
	}
	if kind != "shared" {
		return ErrForbidden
	}
	before, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	var left int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM vault_members WHERE vault_id=$1`, vaultID).Scan(&left); err != nil {
		return err
	}
	if left > 0 {
		// only the last permanent manager cannot go (others may leave)
		if err := keepManager(ctx, tx, vaultID, before); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=nextval('revisions') WHERE id=$1`, vaultID); err != nil {
			return err
		}
		ids, err := vaultMemberIDs(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		if err := touchUsers(ctx, tx, ids); err != nil {
			return err
		}
	} else if _, err := tx.Exec(ctx, `DELETE FROM vaults WHERE id=$1`, vaultID); err != nil {
		return err
	}
	if err := touchUsers(ctx, tx, []int64{userID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RotatedItem is an item sealed again with the new vault key.
type RotatedItem struct {
	ID   string `json:"id"`
	Data string `json:"data"`
}

// Rotation replaces the key of a shared vault: the name and every item
// sealed with the new key, the new key sealed to every member.
type Rotation struct {
	KeyVersion int              `json:"key_version"`
	Data       string           `json:"data"`
	Members    map[int64]string `json:"members"`
	Items      []RotatedItem    `json:"items"`
}

// RotateVault applies a rotation in one transaction. It must cover all
// members and all items exactly; a concurrent change makes it stale.
func (s *Store) RotateVault(ctx context.Context, actor int64, vaultID string, r Rotation) (int64, error) {
	if !SealedOK(r.Data, MaxVaultName) {
		return 0, errors.New("invalid vault data")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	// requireManage locks the vault row first (FOR UPDATE): item saves take
	// it FOR SHARE before they touch an item, so none commits with the old
	// key while the items are counted and re-sealed, and the lock order
	// (vault, then items) is the same everywhere.
	if err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
		return 0, err
	}
	var ver int
	if err := tx.QueryRow(ctx, `SELECT key_version FROM vaults WHERE id=$1 FOR UPDATE`, vaultID).Scan(&ver); err != nil {
		return 0, err
	}
	if ver != r.KeyVersion {
		return 0, ErrStale
	}
	// memberships that ended are not in the list the manager saw: they end
	// now (the new key is not sealed to them)
	rows, err := tx.Query(ctx, `DELETE FROM vault_members WHERE vault_id=$1 AND expires_at <= $2 RETURNING user_id`, vaultID, s.now())
	if err != nil {
		return 0, err
	}
	ended, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, err
	}
	if err := touchUsers(ctx, tx, ended); err != nil {
		return 0, err
	}
	members, err := vaultMemberIDs(ctx, tx, vaultID)
	if err != nil {
		return 0, err
	}
	if len(members) != len(r.Members) {
		return 0, ErrStale
	}
	for _, id := range members {
		k, ok := r.Members[id]
		if !ok {
			return 0, ErrStale
		}
		if !SealedToOK(k, 512) {
			return 0, errors.New("invalid member key")
		}
		if _, err := tx.Exec(ctx, `UPDATE vault_members SET wrapped_key=$3, revision=nextval('revisions') WHERE vault_id=$1 AND user_id=$2`, vaultID, id, k); err != nil {
			return 0, err
		}
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM items WHERE vault_id=$1`, vaultID).Scan(&n); err != nil {
		return 0, err
	}
	if n != len(r.Items) {
		return 0, ErrStale
	}
	seen := map[string]bool{}
	for _, it := range r.Items {
		if seen[it.ID] || !ValidID(it.ID) || !SealedOK(it.Data, MaxItemData) {
			return 0, errors.New("invalid item")
		}
		seen[it.ID] = true
		tag, err := tx.Exec(ctx, `UPDATE items SET data=$3, revision=nextval('revisions') WHERE id=$1 AND vault_id=$2`, it.ID, vaultID, it.Data)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() != 1 {
			return 0, ErrStale
		}
	}
	var rev int64
	if err := tx.QueryRow(ctx, `UPDATE vaults SET data=$2, key_version=key_version+1, needs_rotation=false, revision=nextval('revisions') WHERE id=$1 RETURNING revision`, vaultID, r.Data).Scan(&rev); err != nil {
		return 0, err
	}
	if err := touchUsers(ctx, tx, members); err != nil {
		return 0, err
	}
	return rev, tx.Commit(ctx)
}

// Limits of a rotation request: never below the former fixed limit, never
// above what one request may hold in memory.
const (
	minRotationRequest = 64 << 20
	maxRotationRequest = 512 << 20
)

// rotationLimit is the size a rotation request of a vault may have: every
// item sealed again (about as large as now, at most MaxItemData) and the
// key of every member, with room for JSON.
func rotationLimit(items int, dataBytes int64, members int) int64 {
	n := int64(items)
	worst := n * (MaxItemData + 256)
	expected := dataBytes + dataBytes/4 + n*1024
	limit := int64(1<<20) + int64(members)*1024 + min(worst, expected)
	return max(minRotationRequest, min(limit, maxRotationRequest))
}

// RotationLimit returns the largest rotation request of a vault the user
// manages.
func (s *Store) RotationLimit(ctx context.Context, userID int64, vaultID string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if !ValidID(vaultID) {
		return 0, ErrNotFound
	}
	r, err := memberRights(ctx, tx, vaultID, userID, s.now())
	if errors.Is(err, ErrForbidden) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, err
	}
	if r != "manage" {
		return 0, ErrForbidden
	}
	var items, members int
	var data int64
	if err := tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM items WHERE vault_id=$1), (SELECT COALESCE(sum(length(data)), 0) FROM items WHERE vault_id=$1),
		(SELECT count(*) FROM vault_members WHERE vault_id=$1)`, vaultID).Scan(&items, &data, &members); err != nil {
		return 0, err
	}
	return rotationLimit(items, data, members), nil
}

// Pending is access a group grants that no manager has sealed yet.
type Pending struct {
	VaultID   string `json:"vault_id"`
	UserID    int64  `json:"user_id"`
	Email     string `json:"email"`
	PublicKey string `json:"public_key"`
	Rights    string `json:"rights"`
	GroupID   int64  `json:"group_id"`
}

// PendingAccess lists the pending access of the vaults a user manages.
func (s *Store) PendingAccess(ctx context.Context, userID int64) ([]Pending, error) {
	rows, err := s.db.Query(ctx, `SELECT DISTINCT ON (vg.vault_id, gm.user_id) vg.vault_id::text, u.id, u.email, u.public_key, vg.rights, vg.group_id
		FROM vault_groups vg
		JOIN vault_members me ON me.vault_id=vg.vault_id AND me.user_id=$1 AND (me.expires_at IS NULL OR me.expires_at > $2)
			AND (CASE WHEN me.rights_until <= $2 THEN COALESCE(me.base_rights, me.rights) ELSE me.rights END)='manage'
		JOIN group_members gm ON gm.group_id=vg.group_id
		JOIN users u ON u.id=gm.user_id AND NOT u.disabled
		WHERE NOT EXISTS (SELECT 1 FROM vault_members x WHERE x.vault_id=vg.vault_id AND x.user_id=gm.user_id)
		ORDER BY vg.vault_id, gm.user_id, array_position(ARRAY['manage','edit','view','use'], vg.rights)`, userID, s.now())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Pending, error) {
		var p Pending
		err := r.Scan(&p.VaultID, &p.UserID, &p.Email, &p.PublicKey, &p.Rights, &p.GroupID)
		return p, err
	})
}

// DirectoryEntry is a user others can share with.
type DirectoryEntry struct {
	ID          int64  `json:"id"`
	Email       string `json:"email"`
	DisplayName string `json:"display_name"`
	PublicKey   string `json:"public_key"`
}

// Directory lists the active users with their public keys.
func (s *Store) Directory(ctx context.Context) ([]DirectoryEntry, error) {
	rows, err := s.db.Query(ctx, `SELECT id, email, display_name, public_key FROM users WHERE NOT disabled ORDER BY lower(email)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (DirectoryEntry, error) {
		var d DirectoryEntry
		err := r.Scan(&d.ID, &d.Email, &d.DisplayName, &d.PublicKey)
		return d, err
	})
}

// ---- groups

// Group is a group of users.
type Group struct {
	ID          int64    `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Members     []int64  `json:"members"`
	Emails      []string `json:"emails"`
	Vaults      int      `json:"vaults"`
}

// Groups lists the groups with their members.
func (s *Store) Groups(ctx context.Context) ([]Group, error) {
	rows, err := s.db.Query(ctx, `SELECT g.id, g.name, g.description,
		COALESCE(array_agg(u.id ORDER BY lower(u.email)) FILTER (WHERE u.id IS NOT NULL), '{}'),
		COALESCE(array_agg(u.email ORDER BY lower(u.email)) FILTER (WHERE u.id IS NOT NULL), '{}'),
		(SELECT count(*) FROM vault_groups vg WHERE vg.group_id=g.id)
		FROM groups g LEFT JOIN group_members gm ON gm.group_id=g.id LEFT JOIN users u ON u.id=gm.user_id
		GROUP BY g.id ORDER BY lower(g.name)`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Group, error) {
		var g Group
		err := r.Scan(&g.ID, &g.Name, &g.Description, &g.Members, &g.Emails, &g.Vaults)
		return g, err
	})
}

// Group returns one group.
func (s *Store) Group(ctx context.Context, id int64) (*Group, error) {
	all, err := s.Groups(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i], nil
		}
	}
	return nil, ErrNotFound
}

func cleanGroupName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 || strings.ContainsAny(name, "\r\n\x00") {
		return "", errors.New("a group name has 1–80 characters")
	}
	return name, nil
}

// SaveGroup creates (id 0) or renames a group.
func (s *Store) SaveGroup(ctx context.Context, id int64, name, desc string) (int64, error) {
	name, err := cleanGroupName(name)
	if err != nil {
		return 0, err
	}
	if len(desc) > 300 {
		desc = desc[:300]
	}
	if id == 0 {
		err = s.db.QueryRow(ctx, `INSERT INTO groups(name, description) VALUES($1,$2) RETURNING id`, name, desc).Scan(&id)
	} else {
		var tag interface{ RowsAffected() int64 }
		tag, err = s.db.Exec(ctx, `UPDATE groups SET name=$2, description=$3 WHERE id=$1`, id, name, desc)
		if err == nil && tag.RowsAffected() == 0 {
			err = ErrNotFound
		}
	}
	if isUnique(err) {
		return 0, ErrConflict
	}
	return id, err
}

// dropGroupAccess removes the memberships that came through a group (all
// of them, or of some users or one vault) and marks those vaults for a new
// key. It returns the shared vaults that had a permanent manager before and
// have none now; with strict it refuses such a change (*OrphanError).
func dropGroupAccess(ctx context.Context, tx pgx.Tx, groupID int64, users []int64, vaultID string, strict bool) ([]string, error) {
	q := `DELETE FROM vault_members WHERE group_id=$1`
	args := []any{groupID}
	if users != nil {
		q += ` AND user_id = ANY($2)`
		args = append(args, users)
	}
	if vaultID != "" {
		q += fmt.Sprintf(` AND vault_id=$%d`, len(args)+1)
		args = append(args, vaultID)
	}
	// the managers of the vaults it touches, before the change
	// the same rows, named through the alias m
	where := strings.NewReplacer("group_id", "m.group_id", "user_id", "m.user_id", "vault_id", "m.vault_id").Replace(strings.TrimPrefix(q, "DELETE FROM vault_members WHERE "))
	before := map[string]int{}
	var removedManagers []string
	brows, err := tx.Query(ctx, `SELECT DISTINCT m.vault_id::text FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared' WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	affected, err := pgx.CollectRows(brows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	for _, v := range affected {
		n, err := permanentManagers(ctx, tx, v)
		if err != nil {
			return nil, err
		}
		before[v] = n
	}
	if len(affected) > 0 {
		mrows, err := tx.Query(ctx, `SELECT DISTINCT u.email FROM vault_members m JOIN users u ON u.id=m.user_id
			WHERE m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL AND `+where+` ORDER BY u.email`, args...)
		if err != nil {
			return nil, err
		}
		if removedManagers, err = pgx.CollectRows(mrows, pgx.RowTo[string]); err != nil {
			return nil, err
		}
	}
	rows, err := tx.Query(ctx, q+` RETURNING vault_id::text, user_id`, args...)
	if err != nil {
		return nil, err
	}
	type pair struct {
		v string
		u int64
	}
	gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		err := r.Scan(&p.v, &p.u)
		return p, err
	})
	if err != nil {
		return nil, err
	}
	vaults := map[string]bool{}
	var touched []int64
	for _, p := range gone {
		vaults[p.v] = true
		touched = append(touched, p.u)
	}
	for v := range vaults {
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=nextval('revisions') WHERE id=$1`, v); err != nil {
			return nil, err
		}
		ids, err := vaultMemberIDs(ctx, tx, v)
		if err != nil {
			return nil, err
		}
		touched = append(touched, ids...)
	}
	var orphans []string
	for v, n := range before {
		if n == 0 {
			continue
		}
		now, err := permanentManagers(ctx, tx, v)
		if err != nil {
			return nil, err
		}
		if now == 0 {
			orphans = append(orphans, v)
		}
	}
	sort.Strings(orphans)
	if strict && len(orphans) > 0 {
		return orphans, &OrphanError{Vaults: len(orphans), Users: removedManagers}
	}
	return orphans, touchUsers(ctx, tx, touched)
}

// DeleteGroup removes a group and the access it gave.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := dropGroupAccess(ctx, tx, id, nil, "", true); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM groups WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return tx.Commit(ctx)
}

// SetGroupMembers replaces the members of a group; users who left lose the
// access the group gave them.
func (s *Store) SetGroupMembers(ctx context.Context, id int64, users []int64) error {
	_, _, err := s.ChangeGroupMembers(ctx, id, users)
	return err
}

// ChangeGroupMembers is SetGroupMembers that also returns who was added and
// who was removed (for the audit log).
func (s *Store) ChangeGroupMembers(ctx context.Context, id int64, users []int64) (added, removed []int64, err error) {
	if users == nil {
		users = []int64{}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	// FOR SHARE keeps the group until the commit: a delete running at the
	// same time waits, instead of failing the member insert below.
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM groups WHERE id=$1 FOR SHARE`, id).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `DELETE FROM group_members WHERE group_id=$1 AND NOT (user_id = ANY($2)) RETURNING user_id`, id, users)
	if err != nil {
		return nil, nil, err
	}
	removed, err = pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, nil, err
	}
	if len(removed) > 0 {
		if _, err := dropGroupAccess(ctx, tx, id, removed, "", true); err != nil {
			return nil, nil, err
		}
	}
	rows, err = tx.Query(ctx, `INSERT INTO group_members(group_id, user_id) SELECT $1, u FROM unnest($2::bigint[]) u WHERE EXISTS(SELECT 1 FROM users WHERE id=u) ON CONFLICT DO NOTHING RETURNING user_id`, id, users)
	if err != nil {
		return nil, nil, err
	}
	if added, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
		return nil, nil, err
	}
	sort.Slice(added, func(i, j int) bool { return added[i] < added[j] })
	sort.Slice(removed, func(i, j int) bool { return removed[i] < removed[j] })
	return added, removed, tx.Commit(ctx)
}

// VaultGroup is a group's grant on a vault.
type VaultGroup struct {
	GroupID int64  `json:"group_id"`
	Name    string `json:"name"`
	Rights  string `json:"rights"`
	Members int    `json:"members"`
}

// VaultGroups lists the groups of a vault (for its members).
func (s *Store) VaultGroups(ctx context.Context, userID int64, vaultID string) ([]VaultGroup, error) {
	if _, err := s.VaultMembers(ctx, userID, vaultID); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT g.id, g.name, vg.rights, (SELECT count(*) FROM group_members gm WHERE gm.group_id=g.id)
		FROM vault_groups vg JOIN groups g ON g.id=vg.group_id WHERE vg.vault_id=$1 ORDER BY lower(g.name)`, vaultID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (VaultGroup, error) {
		var v VaultGroup
		err := r.Scan(&v.GroupID, &v.Name, &v.Rights, &v.Members)
		return v, err
	})
}

// PutVaultGroup gives a group access to a vault or changes its rights
// (the memberships through the group follow).
func (s *Store) PutVaultGroup(ctx context.Context, actor int64, vaultID string, groupID int64, rights string) error {
	if !ValidRights(rights) {
		return errors.New("unknown rights")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
		return err
	}
	// with temporary rights, the rights of the own group would become the
	// rights that come back at their end; with temporary or time-limited
	// rights of their own, a member of the group would get the group's
	// rights back through it once their access ended (or after leaving)
	var own bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_members m WHERE m.vault_id=$1 AND m.user_id=$2
		AND (m.group_id=$3 AND m.rights_until IS NOT NULL
			OR (m.rights_until IS NOT NULL OR m.expires_at IS NOT NULL) AND EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=$3 AND gm.user_id=m.user_id)))`, vaultID, actor, groupID).Scan(&own); err != nil {
		return err
	}
	if own {
		return ErrOwnMembership
	}
	before, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO vault_groups(vault_id, group_id, rights) VALUES($1,$2,$3) ON CONFLICT (vault_id, group_id) DO UPDATE SET rights=EXCLUDED.rights`, vaultID, groupID, rights)
	if err != nil {
		if strings.Contains(err.Error(), "foreign key") {
			return ErrNotFound
		}
		return err
	}
	rows, err := tx.Query(ctx, `UPDATE vault_members SET rights=CASE WHEN rights_until IS NULL THEN $3 ELSE rights END, base_rights=CASE WHEN rights_until IS NULL THEN NULL ELSE $3 END, revision=nextval('revisions') WHERE vault_id=$1 AND group_id=$2 RETURNING user_id`, vaultID, groupID, rights)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if err := keepManager(ctx, tx, vaultID, before); err != nil {
		return err
	}
	if err := touchUsers(ctx, tx, ids); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RemoveVaultGroup takes a group's access to a vault away.
func (s *Store) RemoveVaultGroup(ctx context.Context, actor int64, vaultID string, groupID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
		return err
	}
	before, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM vault_groups WHERE vault_id=$1 AND group_id=$2`, vaultID, groupID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if _, err := dropGroupAccess(ctx, tx, groupID, nil, vaultID, false); err != nil {
		return err
	}
	if err := keepManager(ctx, tx, vaultID, before); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// MoveItem moves an item to another vault, sealed again with that vault's
// key; its files go with it. The user needs edit rights in both vaults.
func (s *Store) MoveItem(ctx context.Context, userID int64, id, toVault, data string, base int64, keyVersion *int) (int64, error) {
	if !ValidID(id) || !ValidID(toVault) {
		return 0, ErrNotFound
	}
	if !SealedOK(data, MaxItemData) {
		return 0, errors.New("invalid or too large item")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	var from string
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1`, id).Scan(&from); err != nil {
		return 0, notFound(err)
	}
	// Lock order of every change: vault rows first, then items (a key
	// rotation locks its vault and then re-seals the items). Both vaults,
	// in a fixed order, then the item, which must still be in from.
	locks := []string{from, toVault}
	if toVault < from {
		locks[0], locks[1] = toVault, from
	}
	for i, v := range locks {
		if i == 1 && v == locks[0] {
			break
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id=$1 FOR SHARE`, v); err != nil {
			return 0, err
		}
	}
	var cur string
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1 FOR UPDATE`, id).Scan(&cur); err != nil {
		return 0, notFound(err)
	}
	if cur != from {
		return 0, ErrStale
	}
	for _, v := range []string{from, toVault} {
		r, err := memberRights(ctx, tx, v, userID, s.now())
		if errors.Is(err, ErrForbidden) && v == from {
			return 0, ErrNotFound
		}
		if err != nil {
			return 0, err
		}
		if !canEdit(r) {
			return 0, ErrForbidden
		}
	}
	// sealed with the target vault's key: the one it has now
	if err := checkKeyVersion(ctx, tx, toVault, keyVersion); err != nil {
		return 0, err
	}
	// Members of the old vault learn that the item is gone from it. The
	// removal comes before the moved item (a smaller revision), so members
	// of both vaults remove it and get it back in the same sync.
	if _, err := tx.Exec(ctx, `INSERT INTO tombstones(id, kind, vault_id, revision) VALUES($1,'item',$2,nextval('revisions')) ON CONFLICT (id) DO UPDATE SET vault_id=EXCLUDED.vault_id, revision=EXCLUDED.revision, at=now()`, id, from); err != nil {
		return 0, err
	}
	var rev int64
	err = tx.QueryRow(ctx, `UPDATE items SET vault_id=$2, data=$3, revision=nextval('revisions'), updated_at=$4 WHERE id=$1 AND revision=$5 RETURNING revision`,
		id, toVault, data, s.now(), base).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrStale
	}
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit(ctx)
}

// KnownKeys returns the sealed list of confirmed member keys.
func (s *Store) KnownKeys(ctx context.Context, userID int64) (string, error) {
	var k string
	err := s.db.QueryRow(ctx, `SELECT known_keys FROM users WHERE id=$1`, userID).Scan(&k)
	return k, notFound(err)
}

// SetKnownKeys replaces the sealed list of confirmed member keys.
func (s *Store) SetKnownKeys(ctx context.Context, userID int64, data string) error {
	if data != "" && !SealedOK(data, 256<<10) {
		return errors.New("invalid data")
	}
	_, err := s.db.Exec(ctx, `UPDATE users SET known_keys=$2 WHERE id=$1`, userID, data)
	return err
}

// ExpireMemberships ends time-limited access that ran out; those vaults
// need a new key.
func (s *Store) ExpireMemberships(ctx context.Context) (int, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `DELETE FROM vault_members WHERE expires_at IS NOT NULL AND expires_at <= $1 RETURNING vault_id::text, user_id`, s.now())
	if err != nil {
		return 0, err
	}
	type pair struct {
		v string
		u int64
	}
	gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		err := r.Scan(&p.v, &p.u)
		return p, err
	})
	if err != nil || len(gone) == 0 {
		return 0, err
	}
	var touched []int64
	vaults := map[string]bool{}
	for _, p := range gone {
		touched = append(touched, p.u)
		vaults[p.v] = true
	}
	for v := range vaults {
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=nextval('revisions') WHERE id=$1`, v); err != nil {
			return 0, err
		}
		ids, err := vaultMemberIDs(ctx, tx, v)
		if err != nil {
			return 0, err
		}
		touched = append(touched, ids...)
	}
	if err := touchUsers(ctx, tx, touched); err != nil {
		return 0, err
	}
	return len(gone), tx.Commit(ctx)
}

// SetUserGroups puts a user into exactly the groups with these names
// (from the directory or the identity provider; names compared without
// case). Leaving a group ends the access it gave, also when that leaves a
// shared vault without a manager (the directory decides): their number is
// returned, for a warning.
func (s *Store) SetUserGroups(ctx context.Context, userID int64, names []string) (int, error) {
	lower := make([]string, 0, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			lower = append(lower, n)
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `DELETE FROM group_members gm USING groups g WHERE gm.group_id=g.id AND gm.user_id=$1 AND NOT (lower(g.name) = ANY($2)) RETURNING gm.group_id`, userID, lower)
	if err != nil {
		return 0, err
	}
	left, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, err
	}
	orphans := 0
	for _, g := range left {
		o, err := dropGroupAccess(ctx, tx, g, []int64{userID}, "", false)
		orphans += len(o)
		if err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO group_members(group_id, user_id) SELECT id, $1 FROM groups WHERE lower(name) = ANY($2) ON CONFLICT DO NOTHING`, userID, lower); err != nil {
		return 0, err
	}
	return orphans, tx.Commit(ctx)
}

// GroupManagers tells which shared vaults depend on a group for their
// managers: per member, the vaults that member alone manages through the
// group, and the number of vaults managed only through the group (all
// their permanent managers came with it). The group page warns with it.
func (s *Store) GroupManagers(ctx context.Context, groupID int64) (map[int64]int, int, error) {
	const permanent = `rights='manage' AND rights_until IS NULL AND expires_at IS NULL`
	rows, err := s.db.Query(ctx, `SELECT m.user_id, count(DISTINCT m.vault_id) FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.group_id=$1 AND m.`+strings.ReplaceAll(permanent, " AND ", " AND m.")+`
		AND NOT EXISTS (SELECT 1 FROM vault_members o JOIN users ou ON ou.id=o.user_id AND NOT ou.disabled
			WHERE o.vault_id=m.vault_id AND o.user_id<>m.user_id AND o.`+strings.ReplaceAll(permanent, " AND ", " AND o.")+`)
		GROUP BY m.user_id`, groupID)
	if err != nil {
		return nil, 0, err
	}
	sole := map[int64]int{}
	for rows.Next() {
		var u int64
		var n int
		if err := rows.Scan(&u, &n); err != nil {
			rows.Close()
			return nil, 0, err
		}
		sole[u] = n
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	var only int
	err = s.db.QueryRow(ctx, `SELECT count(DISTINCT m.vault_id) FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.group_id=$1 AND m.`+strings.ReplaceAll(permanent, " AND ", " AND m.")+`
		AND NOT EXISTS (SELECT 1 FROM vault_members o JOIN users ou ON ou.id=o.user_id AND NOT ou.disabled
			WHERE o.vault_id=m.vault_id AND o.group_id IS DISTINCT FROM $1 AND o.`+strings.ReplaceAll(permanent, " AND ", " AND o.")+`)`, groupID).Scan(&only)
	return sole, only, err
}
