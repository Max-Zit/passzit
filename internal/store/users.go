package store

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Roles.
const (
	RoleAdmin = "admin" // users, settings and the audit log, plus an own vault
	RoleUser  = "user"  // an own vault
)

// ValidRole reports a known role.
func ValidRole(r string) bool { return r == RoleAdmin || r == RoleUser }

// User is an account.
type User struct {
	ID          int64
	Email       string
	DisplayName string
	Role        string
	TOTPEnabled bool
	Disabled    bool
	Lang        string
	Prefs       Prefs
	HasRecovery bool
	// SSOLinked: single sign-on is bound to one account of the identity provider.
	SSOLinked bool
	// SSOUsed: the user signed in through the identity provider before (also
	// without a lasting name to link to).
	SSOUsed     bool
	Revision    int64
	CreatedAt   time.Time
	PasswordAt  time.Time
	LastLoginAt *time.Time
	// Proof is the stored hash the master password was checked against (only
	// from CheckAuth): a session starts only while it is still that one.
	Proof string `json:"-"`
}

// Prefs are a user's own choices for the vault clients (not secret).
type Prefs struct {
	// LockMinutes locks the vault after this much inactivity (0 = the default).
	LockMinutes int `json:"lock_minutes,omitempty"`
	// ClipboardSeconds clears copied passwords (0 = the default).
	ClipboardSeconds int `json:"clipboard_seconds,omitempty"`
}

// UsesSSO tells whether the user comes through the identity provider.
func (u *User) UsesSSO() bool { return u.SSOLinked || u.SSOUsed }

// IsAdmin reports the admin role.
func (u *User) IsAdmin() bool { return u != nil && u.Role == RoleAdmin }

// Name is the display name or, without one, the e-mail address.
func (u *User) Name() string {
	if u.DisplayName != "" {
		return u.DisplayName
	}
	return u.Email
}

// NormEmail checks and normalises an e-mail address (the sign-in name).
func NormEmail(s string) (string, error) {
	s = strings.TrimSpace(s)
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 || strings.ContainsAny(s, " \t\r\n<>\"") {
		return "", errors.New("enter a valid e-mail address")
	}
	return strings.ToLower(s), nil
}

const userCols = `id, email, display_name, role, totp_enabled, disabled, lang, prefs, recovery_auth_hash<>'', sso_subject<>'', sso_used, revision, created_at, password_changed_at, last_login_at`

func scanUser(row interface{ Scan(...any) error }) (*User, error) {
	u := &User{}
	var prefs []byte
	err := row.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Role, &u.TOTPEnabled, &u.Disabled, &u.Lang, &prefs, &u.HasRecovery, &u.SSOLinked, &u.SSOUsed,
		&u.Revision, &u.CreatedAt, &u.PasswordAt, &u.LastLoginAt)
	if err == nil {
		_ = json.Unmarshal(prefs, &u.Prefs)
	}
	return u, err
}

// UserCount is the number of accounts (0 = setup not done).
func (s *Store) UserCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM users`).Scan(&n)
	return n, err
}

// Keys are what a client sends to create or re-key an account: the auth
// key (only hashed here) and keys wrapped by keys the server never sees.
type Keys struct {
	KDF               vaultcrypto.KDF `json:"kdf"`
	Salt              string          `json:"salt"`
	Auth              string          `json:"auth"`
	WrappedAccountKey string          `json:"wrapped_account_key"`
}

// ErrWeakKDF refuses a new account whose key derivation is cheaper than
// the policy (a page loaded before the policy changed).
var ErrWeakKDF = errors.New("the key settings are older than the server's policy; reload the page and try again")

var b64urlRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// SealedOK checks the shape of a sealed value (version, nonce, tag, size).
func SealedOK(s string, maxLen int) bool {
	if len(s) > maxLen || !b64urlRE.MatchString(s) {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(raw) >= 1+12+16 && raw[0] == vaultcrypto.Version
}

// B64Len is the decoded length of a base64url value, -1 if it is not one.
func B64Len(s string) int {
	if !b64urlRE.MatchString(s) {
		return -1
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return -1
	}
	return len(raw)
}

// Validate checks the shapes (the server cannot check the contents).
func (k *Keys) Validate() error {
	if err := k.KDF.Validate(); err != nil {
		return err
	}
	if B64Len(k.Salt) != 16 || B64Len(k.Auth) != 32 || !SealedOK(k.WrappedAccountKey, 200) {
		return errors.New("invalid key material")
	}
	return nil
}

// NewAccount is a new user with the keys the client made.
type NewAccount struct {
	Email       string `json:"email"`
	DisplayName string `json:"name"`
	Role        string `json:"-"`
	Keys
	PublicKey         string `json:"public_key"`
	WrappedPrivateKey string `json:"wrapped_private_key"`
	Vault             struct {
		ID         string `json:"id"`
		WrappedKey string `json:"wrapped_key"`
	} `json:"vault"`
	// InviteID is the invitation used up by this account (0 for the setup).
	InviteID int64 `json:"-"`
	// MinKDF is the key derivation of the policy: a new account may not
	// use a cheaper one (nil: not checked).
	MinKDF *vaultcrypto.KDF `json:"-"`
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// ValidID reports a client-made id (a lower-case version 4 UUID).
func ValidID(id string) bool { return uuidRE.MatchString(id) }

// CreateAccount adds a user with the personal vault; with an invitation
// the invitation is used up in the same transaction.
func (s *Store) CreateAccount(ctx context.Context, n NewAccount) (*User, error) {
	email, err := NormEmail(n.Email)
	if err != nil {
		return nil, err
	}
	if !ValidRole(n.Role) {
		return nil, errors.New("unknown role")
	}
	if err := n.Keys.Validate(); err != nil {
		return nil, err
	}
	if n.MinKDF != nil && n.MinKDF.Stronger(n.KDF) {
		return nil, ErrWeakKDF
	}
	if B64Len(n.PublicKey) != 32 || !SealedOK(n.WrappedPrivateKey, 400) || !ValidID(n.Vault.ID) || !SealedOK(n.Vault.WrappedKey, 200) {
		return nil, errors.New("invalid key material")
	}
	if len([]rune(n.DisplayName)) > 100 {
		return nil, errors.New("the name is too long")
	}
	h, err := auth.HashPassword(ctx, n.Auth)
	if err != nil {
		return nil, err
	}
	kdf, _ := json.Marshal(n.KDF)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if n.InviteID != 0 {
		tag, err := tx.Exec(ctx, `UPDATE invites SET used_at=$2 WHERE id=$1 AND used_at IS NULL AND expires_at>$2`, n.InviteID, s.now())
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 0 {
			return nil, ErrNotFound
		}
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO users(email, display_name, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`, email, strings.TrimSpace(n.DisplayName), n.Role, kdf, n.Salt, h,
		n.WrappedAccountKey, n.PublicKey, n.WrappedPrivateKey).Scan(&id)
	if isUnique(err) {
		return nil, ErrConflict
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vaults(id, kind, owner_id) VALUES($1,'personal',$2)`, n.Vault.ID, id); err != nil {
		if isUnique(err) {
			return nil, ErrConflict
		}
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vault_members(vault_id, user_id, wrapped_key, rights) VALUES($1,$2,$3,'manage')`, n.Vault.ID, id, n.Vault.WrappedKey); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.UserByID(ctx, id)
}

// UserByID loads an account.
func (s *Store) UserByID(ctx context.Context, id int64) (*User, error) {
	u, err := scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE id=$1`, id))
	if err != nil {
		return nil, notFound(err)
	}
	return u, nil
}

// UserByEmail loads an account by its sign-in address.
func (s *Store) UserByEmail(ctx context.Context, email string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE lower(email)=lower($1)`, strings.TrimSpace(email)))
	if err != nil {
		return nil, notFound(err)
	}
	return u, nil
}

// Users lists all accounts.
func (s *Store) Users(ctx context.Context) ([]*User, error) {
	rows, err := s.db.Query(ctx, `SELECT `+userCols+` FROM users ORDER BY lower(email)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// Prelogin returns the key-derivation settings and salt of an address.
// Unknown addresses get settings and a salt that look real and stay the
// same (derived from the address with the server's key), so the answer
// does not tell whether an account exists. Both paths read the policy
// history, so they take about the same time.
func (s *Store) Prelogin(ctx context.Context, email string, def vaultcrypto.KDF) (vaultcrypto.KDF, string, error) {
	h, herr := s.kdfHistory(ctx, def)
	var raw []byte
	var salt string
	err := s.db.QueryRow(ctx, `SELECT kdf, salt FROM users WHERE lower(email)=lower($1)`, strings.TrimSpace(email)).Scan(&raw, &salt)
	if errors.Is(err, pgx.ErrNoRows) {
		if herr != nil {
			return def, "", herr
		}
		addr := strings.ToLower(strings.TrimSpace(email))
		fake := s.box.sum("prelogin|" + addr)
		k, since := fakeFromHistory(h, fake[16:19], s.now())
		if since.IsZero() {
			return k, base64.RawURLEncoding.EncodeToString(fake[:16]), nil
		}
		// an account that moves to new settings gets a new salt (the
		// client picks a random one when it re-keys), so a fake does too
		moved := s.box.sum("prelogin|" + addr + "|" + strconv.FormatInt(since.UnixNano(), 10))
		return k, base64.RawURLEncoding.EncodeToString(moved[:16]), nil
	}
	if err != nil {
		return def, "", err
	}
	var k vaultcrypto.KDF
	err = json.Unmarshal(raw, &k)
	return k, salt, err
}

// kdfEpoch is a key derivation setting and since when the policy uses it;
// a zero Since marks the settings accounts had before the history began.
type kdfEpoch struct {
	KDF   vaultcrypto.KDF `json:"kdf"`
	Since time.Time       `json:"since,omitzero"`
}

const settingKDFHistory = "kdf_history"

// kdfHistoryLock serializes changes of the history (pg_advisory_xact_lock).
const kdfHistoryLock = 0x707a6b6466 // "pzkdf"

// fakeUpgradeSpread is how long after a policy change the unknown
// addresses move to the new settings, spread by address, like accounts
// whose owners sign in on different days.
const fakeUpgradeSpread = 60 * 24 * time.Hour

// fakeNeverUpgrade is the share of unknown addresses that stay on their
// first settings, like accounts nobody signs in to (in 1/65536).
const fakeNeverUpgrade = 65536 * 15 / 100

// kdfHistoryData is the stored history: Policy is the setting the policy
// had when it was last saved, Epochs the settings in the order they came.
type kdfHistoryData struct {
	Policy vaultcrypto.KDF `json:"policy"`
	Epochs []kdfEpoch      `json:"epochs"`
}

// kdfHistory loads the history of the policy's key derivation settings.
// The first time it starts it with the settings accounts have now and the
// policy's, all without a date: unknown addresses spread over them as
// over accounts not upgraded yet. Only a saved policy adds to it
// (NoteKDFPolicy): a sign-in page must not write a change it may have
// read half-way or from a fallback.
func (s *Store) kdfHistory(ctx context.Context, def vaultcrypto.KDF) ([]kdfEpoch, error) {
	var h kdfHistoryData
	if err := s.GetSetting(ctx, settingKDFHistory, &h); err != nil {
		return nil, err
	}
	if len(h.Epochs) > 0 {
		return h.Epochs, nil
	}
	return s.changeKDFHistory(ctx, def, false)
}

// changeKDFHistory starts the history if there is none and, with note,
// records def as the policy's new settings when they differ. It holds a
// lock so two changes cannot lose each other.
func (s *Store) changeKDFHistory(ctx context.Context, def vaultcrypto.KDF, note bool) ([]kdfEpoch, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(kdfHistoryLock)); err != nil {
		return nil, err
	}
	var h kdfHistoryData
	if err := s.GetSettingTx(ctx, tx, settingKDFHistory, &h); err != nil {
		return nil, err
	}
	switch {
	case len(h.Epochs) == 0:
		rows, err := tx.Query(ctx, `SELECT DISTINCT kdf FROM users`)
		if err != nil {
			return nil, err
		}
		raws, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return nil, err
		}
		list := []vaultcrypto.KDF{def}
		for _, raw := range raws {
			var k vaultcrypto.KDF
			if json.Unmarshal(raw, &k) != nil || slices.Contains(list, k) {
				continue
			}
			list = append(list, k)
		}
		slices.SortFunc(list, func(a, b vaultcrypto.KDF) int {
			return cmp.Or(cmp.Compare(a.Alg, b.Alg), cmp.Compare(a.M, b.M), cmp.Compare(a.T, b.T), cmp.Compare(a.P, b.P))
		})
		for _, k := range list {
			h.Epochs = append(h.Epochs, kdfEpoch{KDF: k})
		}
	case note && h.Policy != def:
		now := s.now().UTC()
		h.Epochs = cutKDFHistory(append(h.Epochs, kdfEpoch{KDF: def, Since: now}), now)
	default:
		return h.Epochs, nil
	}
	h.Policy = def
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1,$2) ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, settingKDFHistory, raw); err != nil {
		return nil, err
	}
	return h.Epochs, tx.Commit(ctx)
}

// cutKDFHistory drops dated changes that no longer change any answer. Only
// changes every address has passed count: the change and all before it are
// older than fakeUpgradeSpread, so each address has walked all of them and
// leaving one out must give each starting setting the same result there.
// Later changes, still being walked, are never looked at. The starting
// settings always stay, so nothing ever moves back.
func cutKDFHistory(h []kdfEpoch, now time.Time) []kdfEpoch {
	done := 0 // h[:done] is walked by every address
	for done < len(h) && (h[done].Since.IsZero() || !now.Before(h[done].Since.Add(fakeUpgradeSpread))) {
		done++
	}
	for i := 0; i < done; i++ {
		if h[i].Since.IsZero() {
			continue
		}
		without := append(slices.Clone(h[:i]), h[i+1:done]...)
		same := true
		for _, b := range h {
			if !b.Since.IsZero() {
				break
			}
			// the answer and since when it holds (the salt) must both stay
			k1, s1 := walkKDFSince(b.KDF, time.Time{}, h[:done], now, 0)
			k2, s2 := walkKDFSince(b.KDF, time.Time{}, without, now, 0)
			if k1 != k2 || !s1.Equal(s2) {
				same = false
				break
			}
		}
		if same {
			h = append(h[:i:i], h[i+1:]...)
			done--
			i--
		}
	}
	return h
}

// NoteKDFPolicy records the policy's key derivation settings when the
// policy is saved; a change starts a new dated step in the history.
func (s *Store) NoteKDFPolicy(ctx context.Context, def vaultcrypto.KDF) error {
	_, err := s.changeKDFHistory(ctx, def, true)
	return err
}

// upgrades: a client re-keys only where vaultcrypto.Upgrades says so.
var upgrades = vaultcrypto.Upgrades

// walkKDFSince follows the dated changes from k like an account whose
// owner signs in delay after each change: it moves only where the client
// would, and returns since when the result holds.
func walkKDFSince(k vaultcrypto.KDF, since time.Time, h []kdfEpoch, now time.Time, delay time.Duration) (vaultcrypto.KDF, time.Time) {
	for _, e := range h {
		if e.Since.IsZero() || now.Before(e.Since.Add(delay)) {
			continue
		}
		if upgrades(k, e.KDF) {
			k, since = e.KDF, e.Since
		}
	}
	return k, since
}

// fakeFromHistory answers an unknown address with settings an account
// could have. Accounts keep their settings until their owner signs in
// after a policy change, so a fixed answer (the policy) would tell
// unknown addresses apart. The answer comes from the address and the
// history of the policy: it starts on one of the settings accounts had
// when the history began and moves only where a client would re-key, to
// each later policy at a time spread over fakeUpgradeSpread, and some
// addresses never move. It also returns since when the answer holds (zero
// for the starting settings), so the salt can change with it.
func fakeFromHistory(h []kdfEpoch, pick []byte, now time.Time) (vaultcrypto.KDF, time.Time) {
	var base []vaultcrypto.KDF
	for _, e := range h {
		if !e.Since.IsZero() {
			break
		}
		base = append(base, e.KDF)
	}
	var k vaultcrypto.KDF
	switch {
	case len(base) > 0:
		k = base[int(pick[0])%len(base)]
	case len(h) > 0:
		k = h[0].KDF
	}
	u := int(pick[1])<<8 | int(pick[2])
	if u < fakeNeverUpgrade {
		return k, time.Time{}
	}
	delay := time.Duration(float64(fakeUpgradeSpread) * float64(u-fakeNeverUpgrade) / float64(65536-fakeNeverUpgrade))
	return walkKDFSince(k, time.Time{}, h, now, delay)
}

// CheckAuth verifies a sign-in with the auth key. It returns ErrNotFound
// for unknown or disabled users and a wrong key, in about the same time.
func (s *Store) CheckAuth(ctx context.Context, email, authKey string) (*User, error) {
	var id int64
	var hash string
	var disabled bool
	err := s.db.QueryRow(ctx, `SELECT id, auth_hash, disabled FROM users WHERE lower(email)=lower($1)`, strings.TrimSpace(email)).
		Scan(&id, &hash, &disabled)
	if err != nil {
		if berr := auth.BurnTime(ctx, authKey); berr != nil {
			return nil, berr
		}
		return nil, notFound(err)
	}
	ok, err := auth.VerifyPassword(ctx, hash, authKey)
	if err != nil {
		return nil, err
	}
	if !ok || disabled {
		return nil, ErrNotFound
	}
	u, err := s.UserByID(ctx, id)
	if err != nil {
		return nil, err
	}
	u.Proof = hash
	return u, nil
}

// VerifyAuth checks the auth key of a signed-in user (before changes that
// need the master password again). It returns the stored hash it was checked
// against: SetMasterKeys replaces only that one.
func (s *Store) VerifyAuth(ctx context.Context, userID int64, authKey string) (checked string, ok bool, err error) {
	var hash string
	if err := s.db.QueryRow(ctx, `SELECT auth_hash FROM users WHERE id=$1`, userID).Scan(&hash); err != nil {
		return "", false, notFound(err)
	}
	ok, err = auth.VerifyPassword(ctx, hash, authKey)
	return hash, ok, err
}

// AccountKeys is what a client needs to unlock: all wrapped.
type AccountKeys struct {
	KDF               vaultcrypto.KDF `json:"kdf"`
	Salt              string          `json:"salt"`
	WrappedAccountKey string          `json:"wrapped_account_key"`
	PublicKey         string          `json:"public_key"`
	WrappedPrivateKey string          `json:"wrapped_private_key"`
	// RecoveryWrappedKey is handed out only after a recovery key was proven.
	RecoveryWrappedKey string `json:"-"`
}

// AccountKeysOf loads the wrapped keys of a user.
func (s *Store) AccountKeysOf(ctx context.Context, userID int64) (*AccountKeys, error) {
	k := &AccountKeys{}
	var raw []byte
	err := s.db.QueryRow(ctx, `SELECT kdf, salt, wrapped_account_key, public_key, wrapped_private_key, recovery_wrapped_key FROM users WHERE id=$1`, userID).
		Scan(&raw, &k.Salt, &k.WrappedAccountKey, &k.PublicKey, &k.WrappedPrivateKey, &k.RecoveryWrappedKey)
	if err != nil {
		return nil, notFound(err)
	}
	return k, json.Unmarshal(raw, &k.KDF)
}

// SetMasterKeys replaces the auth hash and the wrapped account key (new
// master password, stronger key derivation, recovery) and signs the user
// out everywhere except keepSession ("" = everywhere), in one transaction.
// checked is the auth hash the caller verified (VerifyAuth): when another
// request replaced it meanwhile, nothing changes and the answer is ErrStale
// ("" = no check, after a recovery).
func (s *Store) SetMasterKeys(ctx context.Context, userID int64, k Keys, keepSession, checked string) error {
	return s.setMasterKeys(ctx, userID, k, keepSession, func(cur, _ string) bool { return checked == "" || cur == checked })
}

// RecoverMasterKeys is SetMasterKeys at the end of a recovery. state is what
// CheckRecovery returned: a new master password, recovery key or second
// factor since then, or a disabled account, ends the recovery (ErrStale).
func (s *Store) RecoverMasterKeys(ctx context.Context, userID int64, k Keys, state string) error {
	return s.setMasterKeys(ctx, userID, k, "", func(_, cur string) bool { return cur == state })
}

// recoveryState is what a started recovery depends on.
const recoveryState = `encode(sha256(convert_to(auth_hash||'|'||recovery_auth_hash||'|'||totp_enabled::text||'|'||COALESCE((SELECT string_agg(a.secret, '|' ORDER BY a.id) FROM authenticators a WHERE a.user_id=users.id), '')||'|'||disabled::text, 'UTF8')), 'hex')`

func (s *Store) setMasterKeys(ctx context.Context, userID int64, k Keys, keepSession string, same func(auth, recovery string) bool) error {
	if err := k.Validate(); err != nil {
		return err
	}
	h, err := auth.HashPassword(ctx, k.Auth)
	if err != nil {
		return err
	}
	kdf, _ := json.Marshal(k.KDF)
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var cur, rec string
	if err := tx.QueryRow(ctx, `SELECT auth_hash, `+recoveryState+` FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&cur, &rec); err != nil {
		return notFound(err)
	}
	if !same(cur, rec) {
		return ErrStale
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET kdf=$2, salt=$3, auth_hash=$4, wrapped_account_key=$5, password_changed_at=$6, revision=pz_rev() WHERE id=$1`,
		userID, kdf, k.Salt, h, k.WrappedAccountKey, s.now()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1 AND token_hash<>$2`, userID, keepSession); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SetRecovery stores (or, with empty values, removes) a recovery key. session
// (its hash) and checked, the auth hash the caller verified, must still hold:
// after a new master password meanwhile it is ErrStale.
func (s *Store) SetRecovery(ctx context.Context, userID int64, recoveryAuth, wrapped, session, checked string) error {
	h := ""
	if recoveryAuth != "" || wrapped != "" {
		if B64Len(recoveryAuth) != 32 || !SealedOK(wrapped, 200) {
			return errors.New("invalid key material")
		}
		var err error
		if h, err = auth.HashPassword(ctx, recoveryAuth); err != nil {
			return err
		}
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := lockFactors(ctx, tx, userID, session); err != nil {
		if errors.Is(err, ErrNotFound) {
			return ErrStale
		}
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET recovery_auth_hash=$2, recovery_wrapped_key=$3 WHERE id=$1 AND auth_hash=$4`, userID, h, wrapped, checked)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrStale
	}
	return tx.Commit(ctx)
}

// CheckRecovery verifies a recovery key's auth part; ErrNotFound for
// unknown or disabled users, accounts without a recovery key and a wrong
// key. state is for RecoverMasterKeys.
func (s *Store) CheckRecovery(ctx context.Context, email, recoveryAuth string) (u *User, state string, err error) {
	var id int64
	var hash string
	var disabled bool
	err = s.db.QueryRow(ctx, `SELECT id, recovery_auth_hash, disabled, `+recoveryState+` FROM users WHERE lower(email)=lower($1)`, strings.TrimSpace(email)).
		Scan(&id, &hash, &disabled, &state)
	if err == nil && hash == "" {
		err = pgx.ErrNoRows
	}
	if err != nil {
		if berr := auth.BurnTime(ctx, recoveryAuth); berr != nil {
			return nil, "", berr
		}
		return nil, "", notFound(err)
	}
	ok, err := auth.VerifyPassword(ctx, hash, recoveryAuth)
	if err != nil {
		return nil, "", err
	}
	if !ok || disabled {
		return nil, "", ErrNotFound
	}
	u, err = s.UserByID(ctx, id)
	return u, state, err
}

// UpdateUser changes the name, role and state of an account.
func (s *Store) UpdateUser(ctx context.Context, id int64, displayName, role string, disabled bool) error {
	return retryTx(ctx, func() error { return s.updateUser(ctx, id, displayName, role, disabled) })
}

func (s *Store) updateUser(ctx context.Context, id int64, displayName, role string, disabled bool) error {
	if !ValidRole(role) {
		return errors.New("unknown role")
	}
	if len([]rune(displayName)) > 100 {
		return errors.New("the name is too long")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockAdmins(ctx, tx); err != nil {
		return err
	}
	if err := lockConnections(ctx, tx); err != nil {
		return err
	}
	if disabled {
		// disabled users do not count as managers; the vaults they manage
		// are locked first (vault rows before user rows, as everywhere),
		// so two managers disabled at once cannot both pass the check
		if err := lockManagedVaults(ctx, tx, id); err != nil {
			return err
		}
		var was bool
		if err := tx.QueryRow(ctx, `SELECT disabled FROM users WHERE id=$1 FOR UPDATE`, id).Scan(&was); err != nil {
			return notFound(err)
		}
		if !was {
			if n, err := lastManagerOf(ctx, tx, id); err != nil {
				return err
			} else if n > 0 {
				return ErrLastManagerOfVault
			}
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET display_name=$2, role=$3, disabled=$4 WHERE id=$1`,
		id, strings.TrimSpace(displayName), role, disabled)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	if err := lastAdminGuard(ctx, tx); err != nil {
		return err
	}
	if disabled {
		if _, err := tx.Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, id); err != nil {
			return err
		}
	}
	if disabled || role != RoleAdmin {
		// admin API tokens end with their administrator's rights and do
		// not come back if the account becomes an administrator again
		if _, err := endTokensOf(ctx, tx, id, s.now()); err != nil {
			return err
		}
		if err := endInvitesOf(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// endInvitesOf withdraws the open invitations a user made: they must not
// be a way back in for an administrator who is one no more.
func endInvitesOf(ctx context.Context, tx pgx.Tx, id int64) error {
	_, err := tx.Exec(ctx, `DELETE FROM invites WHERE used_at IS NULL AND lower(created_by)=(SELECT lower(email) FROM users WHERE id=$1)`, id)
	return err
}

// OpenInvitesOf counts the open invitations a user made.
func (s *Store) OpenInvitesOf(ctx context.Context, id int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM invites WHERE used_at IS NULL AND expires_at>$2 AND lower(created_by)=(SELECT lower(email) FROM users WHERE id=$1)`, id, s.now()).Scan(&n)
	return n, err
}

// UpdateDisplayName changes only the name of an account (the user's own
// profile: a role or state an administrator changes meanwhile stays).
func (s *Store) UpdateDisplayName(ctx context.Context, id int64, displayName string) error {
	if len([]rune(displayName)) > 100 {
		return errors.New("the name is too long")
	}
	tag, err := s.db.Exec(ctx, `UPDATE users SET display_name=$2 WHERE id=$1`, id, strings.TrimSpace(displayName))
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// ErrSSOOtherAccount: the user is linked to another account of the
// identity provider.
var ErrSSOOtherAccount = errors.New("linked to another account of the identity provider")

// SSOLinkOK tells whether subject may sign in a user through single
// sign-on: no link yet, or the same one.
func (s *Store) SSOLinkOK(ctx context.Context, userID int64, subject string) (bool, error) {
	var cur string
	if err := s.db.QueryRow(ctx, `SELECT sso_subject FROM users WHERE id=$1`, userID).Scan(&cur); err != nil {
		return false, notFound(err)
	}
	return cur == "" || cur == subject, nil
}

// LinkSSO binds a user to an account of the identity provider on the first
// complete sign-in through it ("": the provider names none; it is only noted
// that the user came through it); ErrSSOOtherAccount when another is bound.
func (s *Store) LinkSSO(ctx context.Context, userID int64, subject string) error {
	if subject == "" { // no lasting name
		_, err := s.db.Exec(ctx, `UPDATE users SET sso_used=true WHERE id=$1 AND NOT sso_used`, userID)
		return err
	}
	tag, err := s.db.Exec(ctx, `UPDATE users SET sso_subject=$2, sso_used=true WHERE id=$1 AND (sso_subject='' OR sso_subject=$2)`, userID, subject)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrSSOOtherAccount
	}
	return err
}

// ResetSSOLink removes the link (an administrator, after the user's account
// at the identity provider changed); the next single sign-on links again.
func (s *Store) ResetSSOLink(ctx context.Context, userID int64) error {
	tag, err := s.db.Exec(ctx, `UPDATE users SET sso_subject='', sso_used=false WHERE id=$1`, userID)
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// lockAdmins lets one change of accounts run at a time (first statement of
// the transaction): two administrators who disable each other at once must
// not both see the other one as the last.
func lockAdmins(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(8821337911)`)
	return err
}

// lastAdminGuard refuses to remove the last way in.
func lastAdminGuard(ctx context.Context, tx pgx.Tx) error {
	var admins int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
		return err
	}
	if admins == 0 {
		return errors.New("at least one enabled administrator must remain")
	}
	return nil
}

// DeleteUser removes an account with its personal vault and items. It
// cannot be undone: nobody else can open that vault.
func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return retryTx(ctx, func() error { return s.deleteUser(ctx, id) })
}

func (s *Store) deleteUser(ctx context.Context, id int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockAdmins(ctx, tx); err != nil {
		return err
	}
	if err := lockConnections(ctx, tx); err != nil {
		return err
	}
	// locked before the count, as in UpdateUser
	if err := lockManagedVaults(ctx, tx, id); err != nil {
		return err
	}
	// (and the account: see managersLeft)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, id); err != nil {
		return err
	}
	if n, err := lastManagerOf(ctx, tx, id); err != nil {
		return err
	} else if n > 0 {
		return ErrLastManagerOfVault
	}
	// Shared vaults the user was in need a new key; those only the user
	// was in go away.
	if _, err := tx.Exec(ctx, `DELETE FROM vaults v WHERE `+soleVault, id); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `UPDATE vaults v SET needs_rotation=true, revision=pz_rev() WHERE v.kind='shared'
		AND EXISTS(SELECT 1 FROM vault_members m WHERE m.vault_id=v.id AND m.user_id=$1) RETURNING v.id::text`, id)
	if err != nil {
		return err
	}
	shared, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if err := endInvitesOf(ctx, tx, id); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	for _, v := range shared {
		ids, err := vaultMemberIDs(ctx, tx, v)
		if err != nil {
			return err
		}
		if err := touchUsers(ctx, tx, ids); err != nil {
			return err
		}
	}
	// the personal vault and its items go with the user (ON DELETE CASCADE)
	if err := lastAdminGuard(ctx, tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SetLang stores the console language of a user.
func (s *Store) SetLang(ctx context.Context, userID int64, lang string) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET lang=$2 WHERE id=$1`, userID, lang)
	return err
}

// SetPrefs stores a user's vault preferences.
func (s *Store) SetPrefs(ctx context.Context, userID int64, p Prefs) error {
	raw, _ := json.Marshal(p)
	_, err := s.db.Exec(ctx, `UPDATE users SET prefs=$2, revision=pz_rev() WHERE id=$1`, userID, raw)
	return err
}

// MarkLogin records a successful sign-in.
func (s *Store) MarkLogin(ctx context.Context, userID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET last_login_at=$2 WHERE id=$1`, userID, s.now())
	return err
}

// ---- second factor

// TwoFactor is a user's second factor state.
type TwoFactor struct {
	Enabled bool
	Apps    []Authenticator
	Codes   []string // hashes of unused recovery codes
}

// GetTwoFactor loads and decrypts the TOTP state.
func (s *Store) GetTwoFactor(ctx context.Context, userID int64) (TwoFactor, error) {
	var t TwoFactor
	err := s.db.QueryRow(ctx, `SELECT totp_enabled, recovery_codes FROM users WHERE id=$1`, userID).Scan(&t.Enabled, &t.Codes)
	if err != nil {
		return t, notFound(err)
	}
	if t.Enabled {
		t.Apps, err = s.authenticators(ctx, userID)
	}
	return t, err
}

// PendingTOTP returns the authenticator secret a sign-in sets up, made on
// the first call (fresh). It belongs to this one sign-in: whoever else signs
// in with the same password gets another secret.
func (s *Store) PendingTOTP(ctx context.Context, sessionHash string, newSecret func() string) (secret string, fresh bool, err error) {
	var sealed string
	mine := s.box.seal("sessions.totp_secret", newSecret())
	// one statement: two requests of the sign-in get the same secret
	err = s.db.QueryRow(ctx, `UPDATE sessions SET totp_secret=CASE WHEN totp_secret='' THEN $2 ELSE totp_secret END WHERE token_hash=$1 AND stage='mfa' RETURNING totp_secret`,
		sessionHash, mine).Scan(&sealed)
	if err != nil {
		return "", false, notFound(err)
	}
	secret, err = s.box.open("sessions.totp_secret", sealed)
	return secret, sealed == mine, err
}

// EnableTOTP turns the second factor on with a secret that was confirmed
// by a valid code, and stores the hashes of new recovery codes. It refuses to
// replace an enabled factor (use ResetTwoFactor first). session (its hash) is
// the sign-in that waits for it: when that ended meanwhile (another master
// password, a reset), it is ErrNotFound.
func (s *Store) EnableTOTP(ctx context.Context, userID int64, session, secret string, step int64, recoveryHashes []string) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockWaiting(ctx, tx, userID, session); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=true, recovery_codes=$2 WHERE id=$1 AND NOT totp_enabled`, userID, recoveryHashes)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errors.New("two-factor sign-in is already set up")
	}
	// the second factor starts with this app alone: nothing added while the
	// account had none (with the password only) becomes a way in
	for _, q := range []string{`DELETE FROM authenticators WHERE user_id=$1`, `DELETE FROM webauthn_credentials WHERE user_id=$1`} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	if err := s.insertApp(ctx, tx, userID, "", secret, step); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UseRecoveryCode consumes a recovery code.
func (s *Store) UseRecoveryCode(ctx context.Context, userID int64, code string) (bool, error) {
	h := auth.HashRecoveryCode(code)
	tag, err := s.db.Exec(ctx, `UPDATE users SET recovery_codes=array_remove(recovery_codes,$2) WHERE id=$1 AND $2=ANY(recovery_codes)`, userID, h)
	return err == nil && tag.RowsAffected() == 1, err
}

// SetRecoveryCodes replaces the recovery codes.
func (s *Store) SetRecoveryCodes(ctx context.Context, userID int64, hashes []string) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET recovery_codes=$2 WHERE id=$1 AND totp_enabled`, userID, hashes)
	return err
}

// ResetTwoFactor removes the second factor (an administrator does this for
// a user who lost the phone); the user sets it up again at the next sign-in.
// Security keys and the passkeys that unlock the vault go too: a lost (or
// planted) key must not keep working after the reset. Admin API tokens the
// user made are revoked for the same reason.
func (s *Store) ResetTwoFactor(ctx context.Context, userID int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := lockConnections(ctx, tx); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET totp_enabled=false, recovery_codes='{}' WHERE id=$1`, userID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	for _, q := range []string{`DELETE FROM authenticators WHERE user_id=$1`, `DELETE FROM webauthn_credentials WHERE user_id=$1`, `DELETE FROM unlock_keys WHERE user_id=$1`, `DELETE FROM sessions WHERE user_id=$1`} {
		if _, err := tx.Exec(ctx, q, userID); err != nil {
			return err
		}
	}
	if _, err := endTokensOf(ctx, tx, userID, s.now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// UpdateNoticeHidden returns the version a user hid the "new version
// available" notice for and until when (no time: not hidden).
func (s *Store) UpdateNoticeHidden(ctx context.Context, userID int64) (string, *time.Time, error) {
	var v string
	var until *time.Time
	err := s.db.QueryRow(ctx, `SELECT update_hidden_version, update_hidden_until FROM users WHERE id=$1`, userID).Scan(&v, &until)
	return v, until, notFound(err)
}

// HideUpdateNotice hides the notice of a version for a user until a time.
func (s *Store) HideUpdateNotice(ctx context.Context, userID int64, version string, until time.Time) error {
	_, err := s.db.Exec(ctx, `UPDATE users SET update_hidden_version=$2, update_hidden_until=$3 WHERE id=$1`, userID, version, until)
	return err
}
