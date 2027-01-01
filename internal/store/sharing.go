package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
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
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE`, ids); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE users SET revision=pz_rev() WHERE id = ANY($1)`, ids)
	return err
}

// shareGroup keeps the members of a group as they are until the commit
// (before the vault is locked): somebody taken out of the group at the same
// moment does not get a membership through it.
func shareGroup(ctx context.Context, tx pgx.Tx, groupID int64) error {
	_, err := tx.Exec(ctx, `SELECT 1 FROM groups WHERE id=$1 FOR SHARE`, groupID)
	return err
}

// changeGroups locks groups whose members change.
func changeGroups(ctx context.Context, tx pgx.Tx, ids []int64) error {
	_, err := tx.Exec(ctx, `SELECT 1 FROM groups WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE`, ids)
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

// ErrLimitedManager is returned when a manager whose rights end (temporary
// rights of a request, or access until a date) tries what only a
// permanent manager may do: otherwise one hour of manage rights could be
// turned into lasting power over the vault.
var ErrLimitedManager = errors.New("your rights to manage this vault are temporary or end on a date; only a permanent manager may do this")

// ErrGroupMembership is returned when a membership that comes through a
// group is removed directly: the group would give it back at once.
var ErrGroupMembership = errors.New("this access comes through a group; an administrator changes the group, or a manager takes the group's access to the vault away")

// ErrGroupWaits is returned when the last member leaves a vault whose
// groups have members without a key yet.
var ErrGroupWaits = errors.New("you are the only one with the key of this vault, and members of its groups still wait for it; give them access first (open the vault's members), take the group away or delete the vault")

// ErrHeldKey is returned when the last member leaves a vault whose manager
// lost it through the company directory: the vault would be deleted, and the
// key PassZit holds for that manager with it.
var ErrHeldKey = errors.New("you are the last one in this vault, and its manager is only out of a group for now; leaving would delete the vault. Ask an administrator to put the manager back into the group first")

// requireManage checks that a user manages a shared vault (at the time now)
// and locks the vault row. It returns when the manage rights end: nil for a
// permanent manager, else the end of the temporary rights or of the access,
// whichever comes first. Such a limited manager may not give manage
// rights, change other managers, delete the vault, or give access beyond
// that end.
func requireManage(ctx context.Context, tx pgx.Tx, vaultID string, userID int64, now time.Time) (*time.Time, error) {
	if !ValidID(vaultID) {
		return nil, ErrNotFound
	}
	var kind string
	if err := tx.QueryRow(ctx, `SELECT kind FROM vaults WHERE id=$1 FOR UPDATE`, vaultID).Scan(&kind); err != nil {
		return nil, notFound(err)
	}
	var rights string
	var base *string
	var until, expires *time.Time
	err := tx.QueryRow(ctx, `SELECT rights, base_rights, rights_until, expires_at FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, userID).Scan(&rights, &base, &until, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	r, err := effectiveRights(rights, base, until, expires, now)
	if errors.Is(err, ErrForbidden) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if kind != "shared" || r != "manage" {
		return nil, ErrForbidden
	}
	// a request that was on its way when the account was disabled (that change
	// locks the vaults the user manages first, so this sees it)
	var disabled bool
	if err := tx.QueryRow(ctx, `SELECT disabled FROM users WHERE id=$1`, userID).Scan(&disabled); err != nil {
		return nil, notFound(err)
	}
	if disabled {
		return nil, ErrForbidden
	}
	end := expires
	if until != nil && until.After(now) && (base == nil || *base != "manage") && (end == nil || until.Before(*end)) {
		end = until
	}
	return end, nil
}

// laterOf returns the later of two times.
func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// permanentManagers counts the managers of a vault whose rights are
// neither temporary nor time-limited (and who are not disabled).
func permanentManagers(ctx context.Context, tx pgx.Tx, vaultID string) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM vault_members m JOIN users u ON u.id=m.user_id AND NOT u.disabled
		WHERE m.vault_id=$1 AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL`, vaultID).Scan(&n)
	return n, err
}

// managersLeft is permanentManagers after a change took some away. Their
// accounts are locked until the commit: one that is being disabled or deleted
// at the same moment is counted as it is then, not as it was.
func managersLeft(ctx context.Context, tx pgx.Tx, vaultID string) (int, error) {
	rows, err := tx.Query(ctx, `SELECT u.id FROM vault_members m JOIN users u ON u.id=m.user_id AND NOT u.disabled
		WHERE m.vault_id=$1 AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL ORDER BY u.id FOR NO KEY UPDATE OF u`, vaultID)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	return len(ids), err
}

// keepManager refuses a change that took away the last permanent manager
// (before: their number before the change). A vault that had none already
// (from an older version) does not block changes that do not add one.
func keepManager(ctx context.Context, tx pgx.Tx, vaultID string, before int) error {
	if before == 0 {
		return nil
	}
	n, err := managersLeft(ctx, tx, vaultID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrLastManager
	}
	return nil
}

// lockVaults locks vault rows FOR UPDATE in the order of their ids (the
// same order everywhere, so two changes cannot wait for each other).
func lockVaults(ctx context.Context, tx pgx.Tx, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id = ANY($1::uuid[]) ORDER BY id FOR UPDATE`, ids)
	return err
}

// lockManagedVaults locks the shared vaults a user manages for good, before
// lastManagerOf counts their other managers: a second change running at
// the same time (another manager disabled, a membership changed) then
// waits and sees this one.
func lockManagedVaults(ctx context.Context, tx pgx.Tx, userID int64) error {
	rows, err := tx.Query(ctx, `SELECT m.vault_id::text FROM vault_members m JOIN vaults v ON v.id=m.vault_id AND v.kind='shared'
		WHERE m.user_id=$1 AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL`, userID)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	return lockVaults(ctx, tx, ids)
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

// RenameVault replaces the sealed name of a shared vault. keyVersion is the
// vault key the name is sealed with: a name sealed with an older key could
// not be opened any more (and a later key rotation would refuse the vault).
func (s *Store) RenameVault(ctx context.Context, userID int64, id, data string, keyVersion *int) error {
	if !SealedOK(data, MaxVaultName) {
		return errors.New("invalid vault data")
	}
	if keyVersion == nil {
		return errors.New("the key version of the vault is missing")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// requireManage locks the vault row: the key cannot change before the commit
	if _, err := requireManage(ctx, tx, id, userID, s.now()); err != nil {
		return err
	}
	if err := checkKeyVersion(ctx, tx, id, keyVersion); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE vaults SET data=$2, revision=pz_rev() WHERE id=$1`, id, data); err != nil {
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
	end, err := requireManage(ctx, tx, id, userID, s.now())
	if err != nil {
		return err
	}
	if end != nil {
		return ErrLimitedManager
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
//
// For a member with temporary rights (an approved request), Rights are the
// rights that come back at the end: the temporary rights stay until then.
// Rights equal to the temporary rights (what older clients send) keep them
// as they are too. EndTemporary ends them now and sets Rights for good.
type MemberChange struct {
	UserID       int64      `json:"user_id"`
	WrappedKey   string     `json:"wrapped_key,omitempty"`
	Rights       string     `json:"rights"`
	GroupID      *int64     `json:"group_id,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	EndTemporary bool       `json:"end_temporary,omitempty"`
	// Seen is the membership the change was made from, for one that exists:
	// when it is another one by now, nothing is changed (ErrStale). Clients
	// before 0.9.23 send none.
	Seen *MemberSeen `json:"seen,omitempty"`
	// KeyVersion is the version of the key in WrappedKey: a new member
	// must not get a key that was replaced meanwhile (ErrStaleKey).
	KeyVersion *int `json:"key_version,omitempty"`
}

// MemberSeen is a membership as a manager saw it: the rights without
// temporary ones, and the end of the access.
type MemberSeen struct {
	Rights    string     `json:"rights"`
	ExpiresAt *time.Time `json:"expires_at"`
}

func sameTime(a, b *time.Time) bool {
	return (a == nil) == (b == nil) && (a == nil || a.Equal(*b))
}

// MemberResult is a membership as PutMember left it (for the audit log).
type MemberResult struct {
	Added bool
	// Rights are the rights in effect now; with RightsUntil, BaseRights
	// come back then.
	Rights      string
	BaseRights  string
	RightsUntil *time.Time
	ExpiresAt   *time.Time
	// TemporaryEnded: the member had temporary rights and the change
	// ended them.
	TemporaryEnded bool
	// Unchanged: the group's access was to be finished, but the user has the
	// vault in another way by now.
	Unchanged bool
}

// PutMember adds a member to a shared vault or changes the rights or end
// of a membership. Through a group, the rights come from the group's grant.
func (s *Store) PutMember(ctx context.Context, actor int64, actorName, vaultID string, c MemberChange) (res MemberResult, err error) {
	err = retryTx(ctx, func() error {
		res, err = s.putMember(ctx, actor, actorName, vaultID, c)
		return err
	})
	return res, err
}

func (s *Store) putMember(ctx context.Context, actor int64, actorName, vaultID string, c MemberChange) (MemberResult, error) {
	var res MemberResult
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer tx.Rollback(ctx)
	if c.GroupID != nil {
		if err := shareGroup(ctx, tx, *c.GroupID); err != nil {
			return res, err
		}
	}
	now := s.now()
	end, err := requireManage(ctx, tx, vaultID, actor, now)
	if err != nil {
		return res, err
	}
	if c.UserID == actor {
		return res, ErrOwnMembership
	}
	before, err := permanentManagers(ctx, tx, vaultID)
	if err != nil {
		return res, err
	}
	var disabled bool
	if err := tx.QueryRow(ctx, `SELECT disabled FROM users WHERE id=$1`, c.UserID).Scan(&disabled); err != nil {
		return res, notFound(err)
	}
	if c.GroupID != nil {
		err := tx.QueryRow(ctx, `SELECT vg.rights FROM vault_groups vg JOIN group_members gm ON gm.group_id=vg.group_id AND gm.user_id=$3
			WHERE vg.vault_id=$1 AND vg.group_id=$2`, vaultID, *c.GroupID, c.UserID).Scan(&c.Rights)
		if errors.Is(err, pgx.ErrNoRows) {
			return res, errors.New("the user is not in a group of this vault")
		}
		if err != nil {
			return res, err
		}
	}
	if !ValidRights(c.Rights) {
		return res, errors.New("unknown rights")
	}
	if c.ExpiresAt != nil && !c.ExpiresAt.After(now) {
		return res, errors.New("the end of the access must be in the future")
	}
	if end != nil && c.Rights == "manage" {
		return res, ErrLimitedManager
	}
	var cur string
	var base *string
	var until, expires *time.Time
	var group *int64
	err = tx.QueryRow(ctx, `SELECT group_id, rights, base_rights, rights_until, expires_at FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, c.UserID).Scan(&group, &cur, &base, &until, &expires)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		if disabled {
			return res, errors.New("the user is disabled")
		}
		if !SealedToOK(c.WrappedKey, 512) {
			return res, errors.New("the vault key for the new member is missing")
		}
		if err := checkKeyVersion(ctx, tx, vaultID, c.KeyVersion); err != nil {
			return res, err
		}
		// a limited manager gives access only until their own rights end
		exp := c.ExpiresAt
		if end != nil && (exp == nil || exp.After(*end)) {
			exp = end
		}
		_, err = tx.Exec(ctx, `INSERT INTO vault_members(vault_id, user_id, wrapped_key, rights, group_id, expires_at, added_by) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			vaultID, c.UserID, c.WrappedKey, c.Rights, c.GroupID, exp, actorName)
		res = MemberResult{Added: true, Rights: c.Rights, ExpiresAt: exp}
	case err != nil:
		return res, err
	case c.GroupID != nil && (group == nil || *group != *c.GroupID):
		// Added directly (or through another group) since the manager's
		// browser read the list of who waits: that decision stands. The
		// group's rights on such a membership would outlive the group.
		return MemberResult{Rights: cur, Unchanged: true}, nil
	default:
		res, err = s.changeMember(ctx, tx, vaultID, c, end, cur, base, until, expires)
	}
	if err != nil {
		return res, err
	}
	// fewer rights or an end for the last permanent manager
	if err := keepManager(ctx, tx, vaultID, before); err != nil {
		return res, err
	}
	if err := touchUsers(ctx, tx, []int64{c.UserID}); err != nil {
		return res, err
	}
	return res, tx.Commit(ctx)
}

// changeMember applies a MemberChange to an existing membership (cur, base,
// until, expires: its row). end is the end of the actor's manage rights
// (nil: a permanent manager).
func (s *Store) changeMember(ctx context.Context, tx pgx.Tx, vaultID string, c MemberChange, end *time.Time, cur string, base *string, until, expires *time.Time) (MemberResult, error) {
	now := s.now()
	temp := until != nil && base != nil && until.After(now)
	perm := cur // the rights without temporary ones
	if until != nil && base != nil {
		perm = *base
	}
	if c.Seen != nil && (c.Seen.Rights != perm || !sameTime(c.Seen.ExpiresAt, expires)) {
		return MemberResult{}, ErrStale
	}
	if end != nil && (cur == "manage" || perm == "manage") {
		// a limited manager does not change other managers
		return MemberResult{}, ErrLimitedManager
	}
	// the end of the access: a limited manager does not make it later than
	// it was or than their own end
	exp := c.ExpiresAt
	if end != nil && expires != nil {
		if latest := laterOf(*expires, *end); exp == nil || exp.After(latest) {
			exp = &latest
		}
	}
	rights, newBase, newUntil := c.Rights, (*string)(nil), (*time.Time)(nil)
	ended := false
	switch {
	case temp && !c.EndTemporary && c.Rights == cur:
		// the rights in effect now: the temporary rights stay
		rights, newBase, newUntil = cur, base, until
	case temp && !c.EndTemporary && rightsRank(c.Rights) < rightsRank(cur):
		// new rights for after the end of the temporary ones
		b := c.Rights
		rights, newBase, newUntil = cur, &b, until
	case temp:
		ended = true
	}
	if end != nil {
		after := rights
		if newBase != nil {
			after = *newBase
		}
		if rightsRank(after) > rightsRank(perm) {
			if newBase != nil {
				// the rights after the temporary ones would outlive this manager
				return MemberResult{}, ErrLimitedManager
			}
			// more rights from a limited manager last only until their end
			p := perm
			rights, newBase, newUntil = c.Rights, &p, end
		}
	}
	_, err := tx.Exec(ctx, `UPDATE vault_members SET rights=$3, base_rights=$4, rights_until=$5, expires_at=$6, revision=pz_rev() WHERE vault_id=$1 AND user_id=$2`,
		vaultID, c.UserID, rights, newBase, newUntil, exp)
	res := MemberResult{Rights: rights, RightsUntil: newUntil, ExpiresAt: exp, TemporaryEnded: ended}
	if newBase != nil {
		res.BaseRights = *newBase
	}
	return res, err
}

// RemoveMember takes a member out of a shared vault (a member may also
// leave). The vault is marked for a new key: the member knew the old one.
func (s *Store) RemoveMember(ctx context.Context, actor int64, vaultID string, userID int64) error {
	return retryTx(ctx, func() error { return s.removeMember(ctx, actor, vaultID, userID) })
}

func (s *Store) removeMember(ctx context.Context, actor int64, vaultID string, userID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var end *time.Time
	if actor != userID {
		if end, err = requireManage(ctx, tx, vaultID, actor, s.now()); err != nil {
			return err
		}
	} else if !ValidID(vaultID) {
		return ErrNotFound
	}
	// the vault row is locked (requireManage does it too): two managers who
	// leave at once cannot both pass the last-manager check below
	var kind string
	if err := tx.QueryRow(ctx, `SELECT kind FROM vaults WHERE id=$1 FOR UPDATE`, vaultID).Scan(&kind); err != nil {
		return notFound(err)
	}
	if kind != "shared" {
		return ErrForbidden
	}
	var group *int64
	var rights string
	var base *string
	var until, expires *time.Time
	err = tx.QueryRow(ctx, `SELECT group_id, rights, base_rights, rights_until, expires_at FROM vault_members WHERE vault_id=$1 AND user_id=$2`, vaultID, userID).Scan(&group, &rights, &base, &until, &expires)
	if err != nil {
		return notFound(err)
	}
	if group != nil {
		// the group would list it as pending again and a manager's
		// browser would seal the vault key once more
		return ErrGroupMembership
	}
	if end != nil {
		// a limited manager does not take other managers out
		if r, err := effectiveRights(rights, base, until, expires, s.now()); err == nil && r == "manage" {
			return ErrLimitedManager
		}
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
	if err := makerLeft(ctx, tx, vaultID, []int64{userID}); err != nil {
		return err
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
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=pz_rev() WHERE id=$1`, vaultID); err != nil {
			return err
		}
		ids, err := vaultMemberIDs(ctx, tx, vaultID)
		if err != nil {
			return err
		}
		if err := touchUsers(ctx, tx, ids); err != nil {
			return err
		}
	} else {
		// the vault goes with its last member, but not while people of a
		// group still wait for their key to it
		var waiting bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_groups vg JOIN group_members gm ON gm.group_id=vg.group_id
			JOIN users u ON u.id=gm.user_id AND NOT u.disabled WHERE vg.vault_id=$1 AND gm.user_id<>$2)`, vaultID, userID).Scan(&waiting); err != nil {
			return err
		}
		if waiting {
			return ErrGroupWaits
		}
		var held bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM held_members WHERE vault_id=$1 AND user_id<>$2)`, vaultID, userID).Scan(&held); err != nil {
			return err
		}
		if held {
			return ErrHeldKey
		}
		if _, err := tx.Exec(ctx, `DELETE FROM vaults WHERE id=$1`, vaultID); err != nil {
			return err
		}
	}
	if err := touchUsers(ctx, tx, []int64{userID}); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// RotatedItem is an item sealed again with the new vault key. Revision is
// the one the manager's browser sealed: an item saved since then makes the
// rotation stale instead of being overwritten.
type RotatedItem struct {
	ID       string `json:"id"`
	Data     string `json:"data"`
	Revision int64  `json:"revision"`
}

// Rotation replaces the key of a shared vault: the name and every item
// sealed with the new key, the new key sealed to every member.
type Rotation struct {
	KeyVersion int              `json:"key_version"`
	Data       string           `json:"data"`
	Members    map[int64]string `json:"members"`
	// Services: the new key sealed to every service user of the vault.
	Services map[int64]string `json:"services,omitempty"`
	Items    []RotatedItem    `json:"items"`
}

// RotateVault applies a rotation in one transaction. It must cover all
// members and all items exactly; a concurrent change makes it stale.
func (s *Store) RotateVault(ctx context.Context, actor int64, vaultID string, r Rotation) (rev int64, err error) {
	err = retryTx(ctx, func() error {
		rev, err = s.rotateVault(ctx, actor, vaultID, r)
		return err
	})
	return rev, err
}

func (s *Store) rotateVault(ctx context.Context, actor int64, vaultID string, r Rotation) (int64, error) {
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
	end, err := requireManage(ctx, tx, vaultID, actor, s.now())
	if err != nil {
		return 0, err
	}
	// a new key makes the held key of a former manager useless: only a
	// permanent manager may do that
	held, err := tx.Exec(ctx, `DELETE FROM held_members WHERE vault_id=$1`, vaultID)
	if err != nil {
		return 0, err
	}
	if end != nil && held.RowsAffected() > 0 {
		return 0, ErrLimitedManager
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
	if err := makerLeft(ctx, tx, vaultID, ended); err != nil {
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
		if _, err := tx.Exec(ctx, `UPDATE vault_members SET wrapped_key=$3, revision=pz_rev() WHERE vault_id=$1 AND user_id=$2`, vaultID, id, k); err != nil {
			return 0, err
		}
	}
	if err := s.rotateServices(ctx, tx, vaultID, r.Services); err != nil {
		return 0, err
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
		tag, err := tx.Exec(ctx, `UPDATE items SET data=$3, revision=pz_rev() WHERE id=$1 AND vault_id=$2 AND revision=$4`, it.ID, vaultID, it.Data, it.Revision)
		if err != nil {
			return 0, err
		}
		if tag.RowsAffected() != 1 {
			return 0, ErrStale
		}
	}
	var rev int64
	if err := tx.QueryRow(ctx, `UPDATE vaults SET data=$2, key_version=key_version+1, needs_rotation=false, revision=pz_rev() WHERE id=$1 RETURNING revision`, vaultID, r.Data).Scan(&rev); err != nil {
		return 0, err
	}
	if err := touchUsers(ctx, tx, members); err != nil {
		return 0, err
	}
	return rev, tx.Commit(ctx)
}

// The largest rotation request: what one request may hold in memory.
const maxRotationRequest = 512 << 20

// rotationLimit is the size a rotation request of a vault may have: every
// item sealed again (about as large as now, at most MaxItemData) and the
// key of every member, with room for JSON. It follows the real vault with
// no fixed floor: anyone may make a vault, and an empty one must not let
// them post large bodies.
func rotationLimit(items int, dataBytes int64, members int) int64 {
	n := int64(items)
	worst := n * (MaxItemData + 256)
	expected := dataBytes + dataBytes/4 + n*1024
	limit := int64(1<<20) + int64(members)*1024 + min(worst, expected)
	return min(limit, maxRotationRequest)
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
		(SELECT count(*) FROM vault_members WHERE vault_id=$1) + (SELECT count(*) FROM service_members WHERE vault_id=$1)`, vaultID).Scan(&items, &data, &members); err != nil {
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
	desc = cut(desc, 300)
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
// have none now; with strict it refuses such a change (*OrphanError),
// without it the keys of those managers are held (held_members).
func dropGroupAccess(ctx context.Context, tx pgx.Tx, groupID int64, users []int64, vaultID string, strict bool, now time.Time) ([]string, error) {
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
	// the vault rows are locked before their managers are counted, so a
	// change to the same vaults at the same time (another group, a user
	// disabled) waits and counts after this one
	if err := lockVaults(ctx, tx, affected); err != nil {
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
	rows, err := tx.Query(ctx, q+` RETURNING vault_id::text, user_id, wrapped_key, rights='manage' AND rights_until IS NULL AND expires_at IS NULL`, args...)
	if err != nil {
		return nil, err
	}
	type pair struct {
		v      string
		u      int64
		key    string
		manage bool
	}
	gone, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		err := r.Scan(&p.v, &p.u, &p.key, &p.manage)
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
		if err := makerLeft(ctx, tx, p.v, []int64{p.u}); err != nil {
			return nil, err
		}
	}
	for v := range vaults {
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=pz_rev() WHERE id=$1`, v); err != nil {
			return nil, err
		}
		ids, err := vaultMemberIDs(ctx, tx, v)
		if err != nil {
			return nil, err
		}
		touched = append(touched, ids...)
	}
	// who managed for good, also while disabled: enabled again, they would
	// have been the way back
	lost := map[string]bool{}
	for _, p := range gone {
		if !p.manage || lost[p.v] {
			continue
		}
		var any bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vault_members WHERE vault_id=$1 AND rights='manage' AND rights_until IS NULL AND expires_at IS NULL)`, p.v).Scan(&any); err != nil {
			return nil, err
		}
		lost[p.v] = !any
	}
	var orphans []string
	for v, n := range before {
		if lost[v] {
			orphans = append(orphans, v)
			continue
		}
		if n == 0 {
			continue
		}
		left, err := managersLeft(ctx, tx, v)
		if err != nil {
			return nil, err
		}
		if left == 0 {
			orphans = append(orphans, v)
		}
	}
	sort.Strings(orphans)
	if strict && len(orphans) > 0 {
		return orphans, &OrphanError{Vaults: len(orphans), Users: removedManagers}
	}
	for _, p := range gone {
		if !p.manage || !slices.Contains(orphans, p.v) {
			continue
		}
		if _, err := tx.Exec(ctx, `INSERT INTO held_members(vault_id, user_id, wrapped_key, key_version, held_at) SELECT id, $2, $3, key_version, $4 FROM vaults WHERE id=$1
			ON CONFLICT (vault_id, user_id) DO UPDATE SET wrapped_key=EXCLUDED.wrapped_key, key_version=EXCLUDED.key_version, held_at=EXCLUDED.held_at`, p.v, p.u, p.key, now); err != nil {
			return nil, err
		}
	}
	return orphans, touchUsers(ctx, tx, touched)
}

// returnHeld gives users their held keys back in the vaults a group of
// theirs has now. With a group that manages the vault they manage it again and
// nothing is held any more; with a group of fewer rights they get those,
// and the key stays held for the way back to managing.
func returnHeld(ctx context.Context, tx pgx.Tx, users []int64) error {
	if len(users) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT h.vault_id::text FROM held_members h JOIN vault_groups vg ON vg.vault_id=h.vault_id
		JOIN group_members gm ON gm.group_id=vg.group_id AND gm.user_id=h.user_id WHERE h.user_id = ANY($1)`, users)
	if err != nil {
		return err
	}
	vaults, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(vaults) == 0 {
		return err
	}
	if err := lockVaults(ctx, tx, vaults); err != nil {
		return err
	}
	rows, err = tx.Query(ctx, `INSERT INTO vault_members(vault_id, user_id, wrapped_key, rights, group_id, added_by)
		SELECT DISTINCT ON (h.vault_id, h.user_id) h.vault_id, h.user_id, h.wrapped_key, vg.rights, vg.group_id, 'returned'
		FROM held_members h JOIN vaults v ON v.id=h.vault_id AND v.key_version=h.key_version
		JOIN vault_groups vg ON vg.vault_id=h.vault_id JOIN group_members gm ON gm.group_id=vg.group_id AND gm.user_id=h.user_id
		WHERE h.user_id = ANY($1)
		ORDER BY h.vault_id, h.user_id, array_position(ARRAY['manage','edit','view','use'], vg.rights)
		ON CONFLICT (vault_id, user_id) DO UPDATE SET rights=EXCLUDED.rights, group_id=EXCLUDED.group_id, base_rights=NULL, rights_until=NULL, expires_at=NULL, revision=pz_rev()
			WHERE EXCLUDED.rights='manage'
		RETURNING user_id`, users)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM held_members h USING vault_members m WHERE h.user_id = ANY($1) AND m.vault_id=h.vault_id AND m.user_id=h.user_id
		AND m.rights='manage' AND m.rights_until IS NULL AND m.expires_at IS NULL`, users); err != nil {
		return err
	}
	return touchUsers(ctx, tx, ids)
}

// HeldVaults counts the shared vaults without a manager whose key is held
// for a user.
func (s *Store) HeldVaults(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM held_members h JOIN vaults v ON v.id=h.vault_id AND v.key_version=h.key_version WHERE h.user_id=$1`, userID).Scan(&n)
	return n, err
}

// SoleVaults counts the shared vaults only this user is in: they go with
// the account.
func (s *Store) SoleVaults(ctx context.Context, userID int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM vaults v WHERE `+soleVault, userID).Scan(&n)
	return n, err
}

// soleVault: nobody but user $1 has, or is held, a key of the shared vault v.
const soleVault = `v.kind='shared' AND (EXISTS(SELECT 1 FROM vault_members m WHERE m.vault_id=v.id AND m.user_id=$1) OR EXISTS(SELECT 1 FROM held_members h WHERE h.vault_id=v.id AND h.user_id=$1))
	AND NOT EXISTS(SELECT 1 FROM vault_members m WHERE m.vault_id=v.id AND m.user_id<>$1) AND NOT EXISTS(SELECT 1 FROM held_members h WHERE h.vault_id=v.id AND h.user_id<>$1)`

// DeleteGroup removes a group and the access it gave.
func (s *Store) DeleteGroup(ctx context.Context, id int64) error {
	return retryTx(ctx, func() error { return s.deleteGroup(ctx, id) })
}

func (s *Store) deleteGroup(ctx context.Context, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM groups WHERE id=$1 FOR UPDATE`, id); err != nil {
		return err
	}
	if _, err := dropGroupAccess(ctx, tx, id, nil, "", true, s.now()); err != nil {
		return err
	}
	// the group may look empty and still be the only way back for a manager
	// whose key is held: only its grant makes them one again
	rows, err := tx.Query(ctx, `SELECT DISTINCT h.vault_id::text, u.email FROM held_members h JOIN users u ON u.id=h.user_id
		JOIN vault_groups vg ON vg.vault_id=h.vault_id AND vg.group_id=$1 AND vg.rights='manage'
		WHERE NOT EXISTS (SELECT 1 FROM vault_groups o WHERE o.vault_id=h.vault_id AND o.group_id<>$1 AND o.rights='manage') ORDER BY 2`, id)
	if err != nil {
		return err
	}
	vaults, held := map[string]bool{}, []string{}
	for rows.Next() {
		var v, m string
		if err := rows.Scan(&v, &m); err != nil {
			rows.Close()
			return err
		}
		vaults[v] = true
		if !slices.Contains(held, m) {
			held = append(held, m)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(vaults) > 0 {
		return &OrphanError{Vaults: len(vaults), Users: held}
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
	_, _, err := s.ChangeGroupMembers(ctx, id, users, nil)
	return err
}

// ChangeGroupMembers is SetGroupMembers that also returns who was added and
// who was removed (for the audit log).
func (s *Store) ChangeGroupMembers(ctx context.Context, id int64, users, seen []int64) (added, removed []int64, err error) {
	err = retryTx(ctx, func() error {
		added, removed, err = s.changeGroup(ctx, id, nil, users, seen)
		return err
	})
	return added, removed, err
}

// GroupText is the name and the description of a group.
type GroupText struct{ Name, Description string }

// ChangeGroup saves a group with its members (see ChangeGroupMembers): all of
// it or nothing.
func (s *Store) ChangeGroup(ctx context.Context, id int64, text GroupText, users, seen []int64) (added, removed []int64, err error) {
	if text.Name, err = cleanGroupName(text.Name); err != nil {
		return nil, nil, err
	}
	text.Description = cut(text.Description, 300)
	err = retryTx(ctx, func() error {
		added, removed, err = s.changeGroup(ctx, id, &text, users, seen)
		return err
	})
	if isUnique(err) {
		err = ErrConflict
	}
	return added, removed, err
}

func (s *Store) changeGroup(ctx context.Context, id int64, text *GroupText, users, seen []int64) (added, removed []int64, err error) {
	if users == nil {
		users = []int64{}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	// The lock keeps the group until the commit: a delete running at the
	// same time waits, instead of failing the member insert below, and so
	// does a manager's browser that gives access through this group.
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM groups WHERE id=$1 FOR NO KEY UPDATE`, id).Scan(&one); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, err
	}
	if seen != nil {
		// the company directory may have changed them since they were read
		var same bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE((SELECT array_agg(user_id ORDER BY user_id) FROM group_members WHERE group_id=$1), '{}') =
			COALESCE((SELECT array_agg(u ORDER BY u) FROM unnest($2::bigint[]) u), '{}')`, id, seen).Scan(&same); err != nil {
			return nil, nil, err
		}
		if !same {
			return nil, nil, ErrStale
		}
	}
	if text != nil {
		if _, err := tx.Exec(ctx, `UPDATE groups SET name=$2, description=$3 WHERE id=$1`, id, text.Name, text.Description); err != nil {
			return nil, nil, err
		}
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
		if _, err := dropGroupAccess(ctx, tx, id, removed, "", true, s.now()); err != nil {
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
	if err := returnHeld(ctx, tx, added); err != nil {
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
	return retryTx(ctx, func() error { return s.putVaultGroup(ctx, actor, vaultID, groupID, rights) })
}

func (s *Store) putVaultGroup(ctx context.Context, actor int64, vaultID string, groupID int64, rights string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := shareGroup(ctx, tx, groupID); err != nil {
		return err
	}
	end, err := requireManage(ctx, tx, vaultID, actor, s.now())
	if err != nil {
		return err
	}
	if end != nil {
		// the access of a group has no end: a manager whose rights end
		// would give more than they have
		return ErrLimitedManager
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
	rows, err := tx.Query(ctx, `UPDATE vault_members SET rights=CASE WHEN rights_until IS NULL THEN $3 ELSE rights END, base_rights=CASE WHEN rights_until IS NULL THEN NULL ELSE $3 END, revision=pz_rev() WHERE vault_id=$1 AND group_id=$2 RETURNING user_id`, vaultID, groupID, rights)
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
	return retryTx(ctx, func() error { return s.removeVaultGroup(ctx, actor, vaultID, groupID) })
}

func (s *Store) removeVaultGroup(ctx context.Context, actor int64, vaultID string, groupID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := shareGroup(ctx, tx, groupID); err != nil {
		return err
	}
	end, err := requireManage(ctx, tx, vaultID, actor, s.now())
	if err != nil {
		return err
	}
	if end != nil {
		return ErrLimitedManager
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
	if _, err := dropGroupAccess(ctx, tx, groupID, nil, vaultID, false, s.now()); err != nil {
		return err
	}
	if err := keepManager(ctx, tx, vaultID, before); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ItemMove tells where an item was moved (for the audit log of shared
// vaults).
type ItemMove struct {
	From, To             string
	FromShared, ToShared bool
}

// MoveItem moves an item to another vault, sealed again with that vault's
// key; its files go with it. The user needs edit rights in both vaults.
func (s *Store) MoveItem(ctx context.Context, userID int64, id, toVault, data string, base int64, keyVersion *int) (int64, ItemMove, error) {
	mv := ItemMove{To: toVault}
	if !ValidID(id) || !ValidID(toVault) {
		return 0, mv, ErrNotFound
	}
	if !SealedOK(data, MaxItemData) {
		return 0, mv, errors.New("invalid or too large item")
	}
	quota := s.quota(ctx)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, mv, err
	}
	defer tx.Rollback(ctx)
	var from string
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1`, id).Scan(&from); err != nil {
		return 0, mv, notFound(err)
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
			return 0, mv, err
		}
	}
	var cur string
	if err := tx.QueryRow(ctx, `SELECT vault_id::text FROM items WHERE id=$1 FOR UPDATE`, id).Scan(&cur); err != nil {
		return 0, mv, notFound(err)
	}
	if cur != from {
		return 0, mv, ErrStale
	}
	for _, v := range []string{from, toVault} {
		r, err := memberRights(ctx, tx, v, userID, s.now())
		if errors.Is(err, ErrForbidden) && v == from {
			return 0, mv, ErrNotFound
		}
		if err != nil {
			return 0, mv, err
		}
		if !canEdit(r) {
			return 0, mv, ErrForbidden
		}
	}
	// sealed with the target vault's key: the one it has now
	if err := checkKeyVersion(ctx, tx, toVault, keyVersion); err != nil {
		return 0, mv, err
	}
	mv.From = from
	if err := tx.QueryRow(ctx, `SELECT (SELECT kind='shared' FROM vaults WHERE id=$1), (SELECT kind='shared' FROM vaults WHERE id=$2)`, from, toVault).Scan(&mv.FromShared, &mv.ToShared); err != nil {
		return 0, mv, err
	}
	if toVault != from {
		// the same limit as for a new item in the target vault (PutItem)
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM items WHERE vault_id=$1`, toVault).Scan(&n); err != nil {
			return 0, mv, err
		}
		if n >= MaxItems {
			return 0, mv, errors.New("the vault is full")
		}
		var same bool
		if err := tx.QueryRow(ctx, `SELECT (SELECT `+itemPool+` FROM vaults v WHERE v.id=$1)=(SELECT `+itemPool+` FROM vaults v WHERE v.id=$2)`, from, toVault).Scan(&same); err != nil {
			return 0, mv, err
		}
		if !same { // else nothing is added
			if err := s.itemSpace(ctx, tx, quota, toVault, int64(len(data))); err != nil {
				return 0, mv, err
			}
		}
	}
	// Members of the old vault learn that the item is gone from it. The
	// removal comes before the moved item (a smaller revision), so members
	// of both vaults remove it and get it back in the same sync.
	if _, err := tx.Exec(ctx, `INSERT INTO tombstones(id, kind, vault_id, revision) VALUES($1,'item',$2,pz_rev()) `+onTombstone, id, from); err != nil {
		return 0, mv, err
	}
	var rev int64
	err = tx.QueryRow(ctx, `UPDATE items SET vault_id=$2, data=$3, revision=pz_rev(), updated_at=$4 WHERE id=$1 AND revision=$5 RETURNING revision`,
		id, toVault, data, s.now(), base).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, mv, ErrStale
	}
	if err != nil {
		return 0, mv, err
	}
	return rev, mv, tx.Commit(ctx)
}

// KnownKeys returns the sealed list of confirmed member keys.
func (s *Store) KnownKeys(ctx context.Context, userID int64) (data string, rev int64, err error) {
	err = s.db.QueryRow(ctx, `SELECT known_keys, known_keys_rev FROM users WHERE id=$1`, userID).Scan(&data, &rev)
	return data, rev, notFound(err)
}

// SetKnownKeys replaces the sealed list of confirmed member keys. base is
// the revision the change was made on: when the list changed since, the
// answer is ErrStale (nil: not checked).
func (s *Store) SetKnownKeys(ctx context.Context, userID int64, data string, base *int64) (rev int64, err error) {
	if data != "" && !SealedOK(data, 256<<10) {
		return 0, errors.New("invalid data")
	}
	err = s.db.QueryRow(ctx, `UPDATE users SET known_keys=$2, known_keys_rev=known_keys_rev+1 WHERE id=$1 AND ($3::bigint IS NULL OR known_keys_rev=$3) RETURNING known_keys_rev`, userID, data, base).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrStale
	}
	return rev, err
}

// ExpireMemberships ends time-limited access that ran out; those vaults
// need a new key.
func (s *Store) ExpireMemberships(ctx context.Context) (int, error) {
	n, err := s.expireMembers(ctx)
	if err != nil {
		return n, err
	}
	m, err := s.expireServices(ctx)
	return n + m, err
}

func (s *Store) expireMembers(ctx context.Context) (n int, err error) {
	err = retryTx(ctx, func() error {
		n, err = s.expireMembersTx(ctx)
		return err
	})
	return n, err
}

func (s *Store) expireMembersTx(ctx context.Context) (int, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	now := s.now()
	rows, err := tx.Query(ctx, `SELECT DISTINCT vault_id::text FROM vault_members WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	due, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(due) == 0 {
		return 0, err
	}
	if err := lockVaults(ctx, tx, due); err != nil {
		return 0, err
	}
	rows, err = tx.Query(ctx, `DELETE FROM vault_members WHERE vault_id = ANY($2::uuid[]) AND expires_at <= $1 RETURNING vault_id::text, user_id`, now, due)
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
		if err := makerLeft(ctx, tx, p.v, []int64{p.u}); err != nil {
			return 0, err
		}
	}
	for v := range vaults {
		if _, err := tx.Exec(ctx, `UPDATE vaults SET needs_rotation=true, revision=pz_rev() WHERE id=$1`, v); err != nil {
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
func (s *Store) SetUserGroups(ctx context.Context, userID int64, names []string) (orphans int, err error) {
	err = retryTx(ctx, func() error {
		orphans, err = s.setUserGroups(ctx, userID, names)
		return err
	})
	return orphans, err
}

func (s *Store) setUserGroups(ctx context.Context, userID int64, names []string) (int, error) {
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
	// the groups the user leaves or joins (none at most sign-ins)
	rows, err := tx.Query(ctx, `SELECT g.id FROM groups g WHERE (lower(g.name) = ANY($2)) <> EXISTS(SELECT 1 FROM group_members gm WHERE gm.group_id=g.id AND gm.user_id=$1)`, userID, lower)
	if err != nil {
		return 0, err
	}
	change, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil || len(change) == 0 {
		return 0, err
	}
	if err := changeGroups(ctx, tx, change); err != nil {
		return 0, err
	}
	rows, err = tx.Query(ctx, `DELETE FROM group_members gm USING groups g WHERE gm.group_id=g.id AND gm.user_id=$1 AND NOT (lower(g.name) = ANY($2)) RETURNING gm.group_id`, userID, lower)
	if err != nil {
		return 0, err
	}
	left, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return 0, err
	}
	// all vaults at once, in their order
	rows, err = tx.Query(ctx, `SELECT DISTINCT vault_id::text FROM vault_members WHERE user_id=$1 AND group_id = ANY($2)`, userID, left)
	if err != nil {
		return 0, err
	}
	vaults, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, err
	}
	if err := lockVaults(ctx, tx, vaults); err != nil {
		return 0, err
	}
	orphans := 0
	for _, g := range left {
		o, err := dropGroupAccess(ctx, tx, g, []int64{userID}, "", false, s.now())
		orphans += len(o)
		if err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO group_members(group_id, user_id) SELECT id, $1 FROM groups WHERE lower(name) = ANY($2) ON CONFLICT DO NOTHING`, userID, lower); err != nil {
		return 0, err
	}
	if err := returnHeld(ctx, tx, []int64{userID}); err != nil {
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
