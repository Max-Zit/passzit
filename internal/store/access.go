package store

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

// ---- secret links (Send)

var sendIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// ValidSendID checks the form of a link id (16 random bytes, base64url).
func ValidSendID(id string) bool { return sendIDRE.MatchString(id) }

// ErrGone is returned for a link that ran out or was deleted.
var ErrGone = errors.New("the link does not work any more")

// ErrLinkCut is returned when the key part of a link is not the one it was
// made with (cut or changed on its way); the opening does not count.
var ErrLinkCut = errors.New("the link is incomplete")

// Send is a secret link as its owner sees it.
type Send struct {
	ID         string     `json:"id"`
	Size       int        `json:"size"`
	Protected  bool       `json:"protected"`
	MaxViews   int        `json:"max_views"`
	Views      int        `json:"views"`
	ExpiresAt  time.Time  `json:"expires_at"`
	CreatedAt  time.Time  `json:"created_at"`
	LastViewed *time.Time `json:"last_viewed,omitempty"`
}

// CreateSend stores a sealed secret. Its data counts toward the owner's
// storage (quota, shared with the files of items). linkHash is the hash of
// the value derived from the link's key ("" from clients before 0.9.17).
func (s *Store) CreateSend(ctx context.Context, owner int64, id string, data []byte, authHash, linkHash string, maxViews int, expires time.Time, quota int64) error {
	if !ValidSendID(id) || len(data) < 1+12+16 || data[0] != 1 {
		return errors.New("invalid link")
	}
	if maxViews < 1 || maxViews > 100 || !expires.After(s.now()) {
		return errors.New("a link opens 1–100 times and ends in the future")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	used, err := lockStorage(ctx, tx, owner)
	if err != nil {
		return err
	}
	if used+int64(len(data)) > quota {
		return ErrQuota
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sends WHERE owner_id=$1`, owner).Scan(&n); err != nil {
		return err
	}
	if n >= 200 {
		return errors.New("too many links; delete old ones")
	}
	_, err = tx.Exec(ctx, `INSERT INTO sends(id, owner_id, data, auth_hash, max_views, expires_at, created_at, link_hash) VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, owner, data, authHash, maxViews, expires, s.now(), linkHash)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Sends lists the links of a user, newest first.
func (s *Store) Sends(ctx context.Context, owner int64) ([]Send, error) {
	rows, err := s.db.Query(ctx, `SELECT id, length(data), auth_hash<>'', max_views, views, expires_at, created_at, last_viewed FROM sends WHERE owner_id=$1 ORDER BY created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Send, error) {
		var x Send
		err := r.Scan(&x.ID, &x.Size, &x.Protected, &x.MaxViews, &x.Views, &x.ExpiresAt, &x.CreatedAt, &x.LastViewed)
		return x, err
	})
}

// DeleteSend removes a link of its owner.
func (s *Store) DeleteSend(ctx context.Context, owner int64, id string) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM sends WHERE id=$1 AND owner_id=$2`, id, owner)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// SendState tells whether a link still works, needs a password and checks
// its key part (it does not count an opening). The links of a disabled
// user do not work.
func (s *Store) SendState(ctx context.Context, id string) (protected, checked bool, err error) {
	if !ValidSendID(id) {
		return false, false, ErrGone
	}
	var views, max int
	var exp time.Time
	err = s.db.QueryRow(ctx, `SELECT s.auth_hash<>'', s.link_hash<>'', s.views, s.max_views, s.expires_at FROM sends s JOIN users u ON u.id=s.owner_id AND NOT u.disabled WHERE s.id=$1`, id).
		Scan(&protected, &checked, &views, &max, &exp)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && (views >= max || !exp.After(s.now()))) {
		return false, false, ErrGone
	}
	return protected, checked, err
}

// OpenSend counts an opening and returns the sealed data. check decides
// about the password (given the stored hash) before the row is locked; a
// wrong one does not count. linkHash is compared with the one the link was
// made with (not for links from before 0.9.17). The data is removed with
// the last allowed opening.
func (s *Store) OpenSend(ctx context.Context, id, linkHash string, check func(hash string) (bool, error)) ([]byte, int, error) {
	protected, hasLink, err := s.SendState(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if hasLink {
		var want string
		if err := s.db.QueryRow(ctx, `SELECT link_hash FROM sends WHERE id=$1`, id).Scan(&want); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, 0, ErrGone
			}
			return nil, 0, err
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(linkHash)) != 1 {
			return nil, 0, ErrLinkCut
		}
	}
	checked := ""
	if protected {
		if err := s.db.QueryRow(ctx, `SELECT auth_hash FROM sends WHERE id=$1`, id).Scan(&checked); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, 0, ErrGone
			}
			return nil, 0, err
		}
		ok, err := check(checked)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			return nil, 0, ErrForbidden
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer tx.Rollback(ctx)
	var data []byte
	var hash string
	var views, max int
	var exp time.Time
	err = tx.QueryRow(ctx, `SELECT data, auth_hash, views, max_views, expires_at FROM sends WHERE id=$1 FOR UPDATE`, id).Scan(&data, &hash, &views, &max, &exp)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, 0, ErrGone
	}
	if err != nil {
		return nil, 0, err
	}
	if views >= max || !exp.After(s.now()) {
		return nil, 0, ErrGone
	}
	if hash != checked {
		return nil, 0, ErrForbidden
	}
	views++
	if views >= max {
		// The last opening: nothing stays on the server.
		_, err = tx.Exec(ctx, `UPDATE sends SET views=$2, last_viewed=$3, data='\x00'::bytea WHERE id=$1`, id, views, s.now())
	} else {
		_, err = tx.Exec(ctx, `UPDATE sends SET views=$2, last_viewed=$3 WHERE id=$1`, id, views, s.now())
	}
	if err != nil {
		return nil, 0, err
	}
	return data, max - views, tx.Commit(ctx)
}

// PurgeSends removes links that ended a week ago (the owners still see
// them for a while).
func (s *Store) PurgeSends(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM sends WHERE expires_at < $1 OR (views >= max_views AND last_viewed < $1)`, s.now().Add(-7*24*time.Hour))
	if err == nil {
		_, err = s.db.Exec(ctx, `UPDATE sends SET data='\x00'::bytea WHERE expires_at < $1 AND length(data) > 1`, s.now())
	}
	return err
}

// ---- emergency access

// Emergency is an emergency-access link between two users.
type Emergency struct {
	ID          int64      `json:"id"`
	GrantorID   int64      `json:"grantor_id"`
	Grantor     string     `json:"grantor"`
	GranteeID   int64      `json:"grantee_id"`
	Grantee     string     `json:"grantee"`
	WaitDays    int        `json:"wait_days"`
	RequestedAt *time.Time `json:"requested_at,omitempty"`
	ApprovedAt  *time.Time `json:"approved_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	// ReadyAt is when the access opens (requested + waiting time).
	ReadyAt *time.Time `json:"ready_at,omitempty"`
	Open    bool       `json:"open"`
	// KeyKind is what is sealed: "vault" (the personal vault key) or
	// "account" (the whole account key, grants made before 0.9.11).
	KeyKind string `json:"key_kind"`
}

// Emergency key kinds.
const (
	EmergencyKeyAccount = "account"
	EmergencyKeyVault   = "vault"
)

func (s *Store) emergencyList(ctx context.Context, where string, id int64) ([]Emergency, error) {
	rows, err := s.db.Query(ctx, `SELECT e.id, e.grantor_id, g.email, e.grantee_id, t.email, e.wait_days, e.requested_at, e.approved_at, e.created_at, e.key_kind
		FROM emergency_contacts e JOIN users g ON g.id=e.grantor_id JOIN users t ON t.id=e.grantee_id WHERE `+where+`=$1 ORDER BY e.created_at`, id)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (Emergency, error) {
		var x Emergency
		err := r.Scan(&x.ID, &x.GrantorID, &x.Grantor, &x.GranteeID, &x.Grantee, &x.WaitDays, &x.RequestedAt, &x.ApprovedAt, &x.CreatedAt, &x.KeyKind)
		return x, err
	})
	for i := range list {
		if t := list[i].RequestedAt; t != nil {
			ready := t.Add(time.Duration(list[i].WaitDays) * 24 * time.Hour)
			list[i].ReadyAt = &ready
			list[i].Open = list[i].ApprovedAt != nil || !s.now().Before(ready)
		}
	}
	return list, err
}

// EmergencyContacts lists the people a user trusts.
func (s *Store) EmergencyContacts(ctx context.Context, grantor int64) ([]Emergency, error) {
	return s.emergencyList(ctx, "e.grantor_id", grantor)
}

// EmergencyGrants lists the people who trust a user.
func (s *Store) EmergencyGrants(ctx context.Context, grantee int64) ([]Emergency, error) {
	return s.emergencyList(ctx, "e.grantee_id", grantee)
}

// AddEmergency makes a user an emergency contact (the personal vault key,
// or from an old client the account key, sealed to the contact's public
// key).
func (s *Store) AddEmergency(ctx context.Context, grantor, grantee int64, sealed, kind string, waitDays int) error {
	if grantor == grantee {
		return errors.New("you cannot be your own emergency contact")
	}
	if !SealedToOK(sealed, 512) || waitDays < 0 || waitDays > 90 || (kind != EmergencyKeyAccount && kind != EmergencyKeyVault) {
		return errors.New("invalid emergency contact")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// the grantor's row is locked: two adds at once cannot both pass the limit
	var id int64
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, grantor).Scan(&id); err != nil {
		return notFound(err)
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM emergency_contacts WHERE grantor_id=$1`, grantor).Scan(&n); err != nil {
		return err
	}
	if n >= 5 {
		return errors.New("at most 5 emergency contacts")
	}
	_, err = tx.Exec(ctx, `INSERT INTO emergency_contacts(grantor_id, grantee_id, sealed_key, wait_days, created_at, key_kind) SELECT $1,$2,$3,$4,$5,$6 WHERE EXISTS(SELECT 1 FROM users WHERE id=$2 AND NOT disabled)`,
		grantor, grantee, sealed, waitDays, s.now(), kind)
	if isUnique(err) {
		return ErrConflict
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ResealEmergency replaces the sealed account key of an old grant with the
// sealed personal vault key (by the grantor's browser). A grant sealed that
// way already is not changed again.
func (s *Store) ResealEmergency(ctx context.Context, grantor, id int64, sealed string) error {
	if !SealedToOK(sealed, 512) {
		return errors.New("invalid emergency contact")
	}
	tag, err := s.db.Exec(ctx, `UPDATE emergency_contacts SET sealed_key=$3, key_kind='vault' WHERE id=$1 AND grantor_id=$2 AND key_kind='account'`, id, grantor, sealed)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// PersonalVaultKey returns a user's personal vault and its key wrapped by
// the user's account key.
func (s *Store) PersonalVaultKey(ctx context.Context, user int64) (id, wrapped string, err error) {
	err = s.db.QueryRow(ctx, `SELECT v.id::text, m.wrapped_key FROM vaults v JOIN vault_members m ON m.vault_id=v.id AND m.user_id=v.owner_id
		WHERE v.owner_id=$1 AND v.kind='personal'`, user).Scan(&id, &wrapped)
	return id, wrapped, notFound(err)
}

// emergencyAct changes a link the user is part of (as grantor or grantee).
func (s *Store) emergencyAct(ctx context.Context, q string, id, user int64) error {
	tag, err := s.db.Exec(ctx, q, id, user, s.now())
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// RequestEmergency starts the waiting time (by the contact).
func (s *Store) RequestEmergency(ctx context.Context, grantee, id int64) error {
	return s.emergencyAct(ctx, `UPDATE emergency_contacts SET requested_at=$3 WHERE id=$1 AND grantee_id=$2 AND requested_at IS NULL`, id, grantee)
}

// ApproveEmergency opens a requested access at once (by the grantor).
func (s *Store) ApproveEmergency(ctx context.Context, grantor, id int64) error {
	return s.emergencyAct(ctx, `UPDATE emergency_contacts SET approved_at=$3 WHERE id=$1 AND grantor_id=$2 AND requested_at IS NOT NULL AND approved_at IS NULL`, id, grantor)
}

// RejectEmergency ends a request (by the grantor); the contact stays.
func (s *Store) RejectEmergency(ctx context.Context, grantor, id int64) error {
	return s.emergencyAct(ctx, `UPDATE emergency_contacts SET requested_at=NULL, approved_at=NULL WHERE id=$1 AND grantor_id=$2 AND requested_at IS NOT NULL AND $3::timestamptz IS NOT NULL`, id, grantor)
}

// DeleteEmergency removes a link (by either side).
func (s *Store) DeleteEmergency(ctx context.Context, user, id int64) error {
	return s.emergencyAct(ctx, `DELETE FROM emergency_contacts WHERE id=$1 AND (grantor_id=$2 OR grantee_id=$2) AND $3::timestamptz IS NOT NULL`, id, user)
}

// EmergencyVault is what an emergency contact gets once the access is
// open: the sealed key (the personal vault key; in a grant from before
// 0.9.11 the account key, which opens the vault key wrapped by it), and
// the vault's items (all still encrypted).
type EmergencyVault struct {
	Grantor    string `json:"grantor"`
	SealedKey  string `json:"sealed_key"`
	KeyKind    string `json:"key_kind"`
	VaultID    string `json:"vault_id"`
	WrappedKey string `json:"wrapped_key"`
	Items      []Item `json:"items"`
}

// openGrant is the emergency access id of the contact grantee when it is open.
func (s *Store) openGrant(ctx context.Context, grantee, id int64) (*Emergency, error) {
	list, err := s.EmergencyGrants(ctx, grantee)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID != id {
			continue
		}
		if !list[i].Open {
			return nil, ErrForbidden
		}
		return &list[i], nil
	}
	return nil, ErrNotFound
}

// EmergencyFile returns a sealed file of the vault an open access shows
// (not of items in the trash, which it does not show either).
func (s *Store) EmergencyFile(ctx context.Context, grantee, id int64, file string) (data []byte, grantor string, err error) {
	if !ValidID(file) {
		return nil, "", ErrNotFound
	}
	e, err := s.openGrant(ctx, grantee, id)
	if err != nil {
		return nil, "", err
	}
	err = s.db.QueryRow(ctx, `SELECT a.data FROM attachments a JOIN items i ON i.id=a.item_id AND i.deleted_at IS NULL
		JOIN vaults v ON v.id=i.vault_id AND v.kind='personal' AND v.owner_id=$2 WHERE a.id=$1`, file, e.GrantorID).Scan(&data)
	return data, e.Grantor, notFound(err)
}

// EmergencyOpen returns the grantor's vault for an open access.
func (s *Store) EmergencyOpen(ctx context.Context, grantee, id int64) (*EmergencyVault, error) {
	e, err := s.openGrant(ctx, grantee, id)
	if err != nil {
		return nil, err
	}
	out := &EmergencyVault{Grantor: e.Grantor, KeyKind: e.KeyKind, Items: []Item{}}
	if err := s.db.QueryRow(ctx, `SELECT e.sealed_key, v.id::text, m.wrapped_key FROM emergency_contacts e
		JOIN vaults v ON v.owner_id=e.grantor_id AND v.kind='personal' JOIN vault_members m ON m.vault_id=v.id AND m.user_id=e.grantor_id
		WHERE e.id=$1`, id).Scan(&out.SealedKey, &out.VaultID, &out.WrappedKey); err != nil {
		return nil, notFound(err)
	}
	rows, err := s.db.Query(ctx, `SELECT id::text, vault_id::text, data, revision, created_at, updated_at, deleted_at FROM items WHERE vault_id=$1 AND deleted_at IS NULL`, out.VaultID)
	if err != nil {
		return nil, err
	}
	out.Items, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Item, error) {
		var it Item
		err := r.Scan(&it.ID, &it.VaultID, &it.Data, &it.Revision, &it.CreatedAt, &it.UpdatedAt, &it.DeletedAt)
		return it, err
	})
	return out, err
}

// ---- who used an item of a shared vault

// AccessEntry is one use of an item.
type AccessEntry struct {
	Email  string    `json:"email"`
	Action string    `json:"action"`
	IP     string    `json:"ip"`
	Device string    `json:"device"`
	Via    string    `json:"via"`
	At     time.Time `json:"at"`
	// Purpose is what a service (FullZit) says it read the item for.
	Purpose string `json:"purpose,omitempty"`
}

// ItemActions are the uses clients report: shown, copied, filled, opened
// as a connection, the password changed or a former one restored.
var ItemActions = map[string]bool{"show": true, "copy": true, "fill": true, "view": true, "connect": true, "changed": true, "restored": true, "rotated": true}

// ItemVias are where a use came from.
var ItemVias = map[string]bool{"web": true, "extension": true, "console": true, "cli": true}

// LogItemAccess records a use of an item in a shared vault (items of
// personal vaults are not logged).
func (s *Store) LogItemAccess(ctx context.Context, userID int64, email, itemID, action, ip, device, via string) error {
	if !ValidID(itemID) || !ItemActions[action] || !ItemVias[via] {
		return ErrNotFound
	}
	device = cut(device, 120)
	tag, err := s.db.Exec(ctx, `INSERT INTO item_access(item_id, vault_id, user_id, email, action, ip, device, via, at)
		SELECT i.id, i.vault_id, $2, $3, $4, $5, $7, $8, $6 FROM items i JOIN vaults v ON v.id=i.vault_id AND v.kind='shared'
		JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $6) WHERE i.id=$1`, itemID, userID, email, action, ip, s.now(), device, via)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// ItemAccessLog returns the last uses of an item (for the vault's managers).
// Only uses in vaults the user manages are listed: an item moved to another
// vault does not take its log to the managers there.
func (s *Store) ItemAccessLog(ctx context.Context, userID int64, itemID string) ([]AccessEntry, error) {
	if !ValidID(itemID) {
		return nil, ErrNotFound
	}
	now := s.now()
	var rights string
	err := s.db.QueryRow(ctx, `SELECT (CASE WHEN m.rights_until <= $3 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END)
		FROM items i JOIN vault_members m ON m.vault_id=i.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3) WHERE i.id=$1`, itemID, userID, now).Scan(&rights)
	if err != nil {
		return nil, notFound(err)
	}
	if rights != "manage" {
		return nil, ErrForbidden
	}
	rows, err := s.db.Query(ctx, `SELECT a.email, a.action, a.ip, a.device, a.via, a.at, a.purpose FROM item_access a
		JOIN vault_members m ON m.vault_id=a.vault_id AND m.user_id=$2 AND (m.expires_at IS NULL OR m.expires_at > $3)
			AND (CASE WHEN m.rights_until <= $3 THEN COALESCE(m.base_rights, m.rights) ELSE m.rights END)='manage'
		WHERE a.item_id=$1 ORDER BY a.at DESC, a.id DESC LIMIT 200`, itemID, userID, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (AccessEntry, error) {
		var a AccessEntry
		err := r.Scan(&a.Email, &a.Action, &a.IP, &a.Device, &a.Via, &a.At, &a.Purpose)
		return a, err
	})
}

// PurgeItemAccess forgets uses older than a year.
func (s *Store) PurgeItemAccess(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM item_access WHERE at < $1`, s.now().AddDate(-1, 0, 0))
	return err
}

// ---- four-eyes approvals

// Approval is a sensitive action waiting for a second administrator.
type Approval struct {
	ID          int64               `json:"id"`
	Action      string              `json:"action"`
	Summary     string              `json:"summary"`
	Path        string              `json:"path"`
	Form        map[string][]string `json:"form"`
	RequestedBy string              `json:"requested_by"`
	RequestedAt time.Time           `json:"requested_at"`
	DecidedBy   string              `json:"decided_by"`
	DecidedAt   *time.Time          `json:"decided_at,omitempty"`
	Status      string              `json:"status"`
	Result      string              `json:"result"`
	// Changes are what the action changes, for the one who approves it.
	Changes []ApprovalChange `json:"changes"`
	// State names what the action started from (see web.approvalState).
	State string `json:"-"`
}

// ApprovalChange is one changed value of a held action. Secrets are only
// named, never shown.
type ApprovalChange struct {
	Label string `json:"label"`
	From  string `json:"from,omitempty"`
	To    string `json:"to,omitempty"`
}

// CreateApproval stores a request (the form of the action as it was sent).
func (s *Store) CreateApproval(ctx context.Context, a Approval) (int64, error) {
	raw, _ := json.Marshal(a.Form)
	if a.Changes == nil {
		a.Changes = []ApprovalChange{}
	}
	changes, _ := json.Marshal(a.Changes)
	var id int64
	err := s.db.QueryRow(ctx, `INSERT INTO approvals(action, summary, path, form, requested_by, requested_at, changes, state) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		a.Action, a.Summary, a.Path, raw, a.RequestedBy, s.now(), changes, a.State).Scan(&id)
	return id, err
}

// Approvals lists the pending requests and the last decisions.
func (s *Store) Approvals(ctx context.Context) ([]Approval, error) {
	if _, err := s.db.Exec(ctx, `UPDATE approvals SET status='expired', decided_at=$1 WHERE status='pending' AND requested_at < $2`, s.now(), s.now().Add(-24*time.Hour)); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT id, action, summary, path, form, requested_by, requested_at, decided_by, decided_at, status, result, changes FROM approvals
		WHERE status='pending' OR requested_at > $1 ORDER BY status='pending' DESC, requested_at DESC LIMIT 100`, s.now().AddDate(0, 0, -30))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Approval, error) {
		var a Approval
		var raw, changes []byte
		err := r.Scan(&a.ID, &a.Action, &a.Summary, &a.Path, &raw, &a.RequestedBy, &a.RequestedAt, &a.DecidedBy, &a.DecidedAt, &a.Status, &a.Result, &changes)
		if err == nil {
			err = json.Unmarshal(raw, &a.Form)
		}
		if err == nil {
			err = json.Unmarshal(changes, &a.Changes)
		}
		return a, err
	})
}

// ErrOwnApproval is returned when an administrator approves their own request.
var ErrOwnApproval = errors.New("you cannot approve your own request")

// TakeApproval marks a pending request as decided (once) and returns it.
// Nobody approves their own request (the requester may reject it, which
// withdraws it); ErrNotFound means it is not waiting any more.
func (s *Store) TakeApproval(ctx context.Context, id int64, by, status string) (*Approval, error) {
	var a Approval
	var raw, changes []byte
	err := s.db.QueryRow(ctx, `UPDATE approvals SET status=$3, decided_by=$2, decided_at=$4 WHERE id=$1 AND status='pending' AND requested_at > $5
		AND ($3 <> 'approved' OR lower(requested_by) <> lower($2))
		RETURNING id, action, summary, path, form, requested_by, requested_at, status, state, changes`, id, by, status, s.now(), s.now().Add(-24*time.Hour)).
		Scan(&a.ID, &a.Action, &a.Summary, &a.Path, &raw, &a.RequestedBy, &a.RequestedAt, &a.Status, &a.State, &changes)
	if errors.Is(err, pgx.ErrNoRows) && status == "approved" {
		var own bool
		if s.db.QueryRow(ctx, `SELECT lower(requested_by)=lower($2) FROM approvals WHERE id=$1 AND status='pending' AND requested_at > $3`, id, by, s.now().Add(-24*time.Hour)).Scan(&own) == nil && own {
			return nil, ErrOwnApproval
		}
	}
	if err != nil {
		return nil, notFound(err)
	}
	if len(changes) > 0 {
		if err := json.Unmarshal(changes, &a.Changes); err != nil {
			return nil, err
		}
	}
	return &a, json.Unmarshal(raw, &a.Form)
}

// ReopenApproval lets an approved request that could not run wait again.
func (s *Store) ReopenApproval(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `UPDATE approvals SET status='pending', decided_by='', decided_at=NULL WHERE id=$1 AND status='approved' AND result=''`, id)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// FinishApproval records how the approved action went.
func (s *Store) FinishApproval(ctx context.Context, id int64, ok bool, result string) error {
	status := "approved"
	if !ok {
		status = "failed"
	}
	_, err := s.db.Exec(ctx, `UPDATE approvals SET status=$2, result=$3 WHERE id=$1`, id, status, result)
	return err
}

// PendingApprovals counts the requests waiting (for the menu).
func (s *Store) PendingApprovals(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM approvals WHERE status='pending' AND requested_at > $1`, s.now().Add(-24*time.Hour)).Scan(&n)
	return n, err
}
