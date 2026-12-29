package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// accountResp is what a client needs to unlock and to follow the policy.
type accountResp struct {
	Email       string `json:"email"`
	Name        string `json:"name"`
	Role        string `json:"role"`
	HasRecovery bool   `json:"has_recovery"`
	// OfferRecovery: a new account without a recovery key (one that had to
	// sign in through the company first was not offered any yet).
	OfferRecovery bool `json:"offer_recovery,omitempty"`
	*store.AccountKeys
	// Policy: lock and clipboard times in effect for this user, the key
	// derivation new keys should use, the minimum master-password length.
	LockMinutes      int             `json:"lock_minutes"`
	ClipboardSeconds int             `json:"clipboard_seconds"`
	PolicyKDF        vaultcrypto.KDF `json:"policy_kdf"`
	MinLength        int             `json:"min_length"`
	TrashDays        int             `json:"trash_days"`
	BreachCheck      bool            `json:"breach_check"`
	NoExport         bool            `json:"no_export"`
	SharedAdminsOnly bool            `json:"shared_admins_only"`
	NoSends          bool            `json:"no_sends"`
	HistoryCount     int             `json:"history_count"`
}

func (s *Server) apiAccount(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	k, err := s.store.AccountKeysOf(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := s.policy(r.Context())
	lock, clip := s.clientPrefs(r.Context(), u)
	writeJSON(w, http.StatusOK, accountResp{Email: u.Email, Name: u.DisplayName, Role: u.Role, HasRecovery: u.HasRecovery, OfferRecovery: s.firstRecoveryOK(u), AccountKeys: k,
		LockMinutes: lock, ClipboardSeconds: clip, PolicyKDF: p.KDF, MinLength: p.MinPasswordLength, TrashDays: p.TrashDays, BreachCheck: p.BreachCheck,
		NoExport: p.NoExport, SharedAdminsOnly: p.SharedAdminsOnly, NoSends: p.NoSends, HistoryCount: p.HistoryCount})
}

// apiSessionKey hands the browser the key it encrypts its unlocked keys
// with in its session storage (the key lives only in this session).
func (s *Server) apiSessionKey(w http.ResponseWriter, r *http.Request) {
	k, err := s.store.UnlockKey(r.Context(), sessionFrom(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"key": k})
}

// apiSessionLock makes the keys the browser kept useless.
func (s *Server) apiSessionLock(w http.ResponseWriter, r *http.Request) {
	if err := s.store.LockSession(r.Context(), sessionFrom(r)); err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type changePasswordReq struct {
	CurrentAuth string `json:"current_auth"`
	store.Keys
}

// checkCurrent verifies the current master password (its auth key).
func (s *Server) checkCurrent(w http.ResponseWriter, r *http.Request, authKey string) bool {
	_, ok := s.checkCurrentHash(w, r, authKey)
	return ok
}

// setKeys saves new master keys for the signed-in user after a checked
// current password; checked is the hash checkCurrentHash returned.
func (s *Server) setKeys(w http.ResponseWriter, r *http.Request, k store.Keys, checked string) bool {
	err := s.store.SetMasterKeys(r.Context(), userFrom(r).ID, k, sessionFrom(r).Hash, checked)
	switch {
	case errors.Is(err, store.ErrStale):
		apiError(w, http.StatusConflict, "stale", s.msg(r, "The master password was changed elsewhere a moment ago. Sign in again."))
	case errors.Is(err, auth.ErrBusy):
		s.busy(w, r)
	case err != nil:
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, storeErr(err)))
	}
	return err == nil
}

// checkCurrentHash is checkCurrent and returns the stored hash the password
// was checked against.
func (s *Server) checkCurrentHash(w http.ResponseWriter, r *http.Request, authKey string) (checked string, good bool) {
	u := userFrom(r)
	if !s.guardOK(w, r, u.Email) {
		return "", false
	}
	release, free := s.hashGate(w, r)
	if !free {
		return "", false
	}
	defer release()
	hash, ok, err := "", false, error(nil)
	if store.B64Len(authKey) == 32 {
		hash, ok, err = s.store.VerifyAuth(r.Context(), u.ID, authKey)
	}
	if err != nil {
		s.serverError(w, r, err)
		return "", false
	}
	if !ok {
		s.guard.fail(r.Context(), clientIP(r), u.Email, "master password check")
		s.audit(r, "password.failed", "user:"+u.Email, "wrong current master password")
		apiError(w, http.StatusForbidden, "wrong", s.msg(r, "The current master password is wrong."))
		return "", false
	}
	return hash, true
}

func (s *Server) apiChangePassword(w http.ResponseWriter, r *http.Request) {
	var q changePasswordReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	checked, ok := s.checkCurrentHash(w, r, q.CurrentAuth)
	if !ok {
		return
	}
	u := userFrom(r)
	if !s.setKeys(w, r, q.Keys, checked) {
		return
	}
	s.revokeTokensAfter(r, u.ID, u.Email)
	s.audit(r, "password.change", "user:"+u.Email, "master password changed; other sessions ended")
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "Your PassZit master password was changed",
		Lines: [][]any{{"The master password of your PassZit account was changed (from the address %s). All other sessions were signed out.", clientIP(r)},
			{"If this was not you, tell your administrator at once."}}}, "/login")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiUpgradeKDF re-keys an account to the policy's stronger key
// derivation (the client does it right after an unlock).
func (s *Server) apiUpgradeKDF(w http.ResponseWriter, r *http.Request) {
	var q changePasswordReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	p := s.policy(r.Context())
	if q.KDF != p.KDF {
		apiError(w, http.StatusBadRequest, "invalid", "Only the key derivation of the policy is accepted.")
		return
	}
	u := userFrom(r)
	// only to settings that are stronger somewhere and weaker nowhere (an
	// old web vault tab still compares the product of memory and passes)
	cur, err := s.store.AccountKeysOf(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !vaultcrypto.Upgrades(cur.KDF, p.KDF) {
		apiError(w, http.StatusBadRequest, "invalid", "The key derivation of the policy is not stronger than the account's.")
		return
	}
	checked, ok := s.checkCurrentHash(w, r, q.CurrentAuth)
	if !ok || !s.setKeys(w, r, q.Keys, checked) {
		return
	}
	s.audit(r, "password.kdf", "user:"+u.Email, "key derivation upgraded to %s m=%d t=%d p=%d", p.KDF.Alg, p.KDF.M, p.KDF.T, p.KDF.P)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type recoveryReq struct {
	factorReq
	RecoveryAuth       string `json:"recovery_auth"`
	RecoveryWrappedKey string `json:"recovery_wrapped_key"`
}

// firstRecovery is how long after an account was made its first recovery key
// needs the master password only: the sign-up offers one right after the
// second factor was set up.
const firstRecovery = time.Hour

func (s *Server) firstRecoveryOK(u *store.User) bool {
	return !u.HasRecovery && s.now().Sub(u.CreatedAt) < firstRecovery
}

// apiSetRecovery creates, replaces or (empty values) removes the recovery key.
// Like the other ways into an account it asks for the second factor, and the
// user hears of it.
func (s *Server) apiSetRecovery(w http.ResponseWriter, r *http.Request) {
	var q recoveryReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	u, x := userFrom(r), sessionFrom(r)
	var checked string
	var ok bool
	if s.firstRecoveryOK(u) {
		checked, ok = s.checkCurrentHash(w, r, q.CurrentAuth)
	} else {
		checked, ok = s.confirmFactorHash(w, r, q.factorReq, "recovery key", true)
	}
	if !ok {
		return
	}
	if err := s.store.SetRecovery(r.Context(), u.ID, q.RecoveryAuth, q.RecoveryWrappedKey, x.Hash, checked); err != nil {
		if errors.Is(err, store.ErrStale) {
			apiError(w, http.StatusConflict, "stale", s.msg(r, "The master password was changed elsewhere a moment ago. Sign in again."))
			return
		}
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, storeErr(err)))
		return
	}
	m := mailText{Subject: "A recovery key was made for your PassZit account",
		Lines: [][]any{{"A new recovery key was made for your PassZit account (from the address %s). A former one no longer works.", clientIP(r)}}}
	if q.RecoveryAuth == "" {
		s.audit(r, "recovery.remove", "user:"+u.Email, "recovery key removed")
		m = mailText{Subject: "The recovery key of your PassZit account was removed",
			Lines: [][]any{{"The recovery key of your PassZit account was removed (from the address %s).", clientIP(r)}}}
	} else {
		s.audit(r, "recovery.set", "user:"+u.Email, "new recovery key created")
	}
	m.Lines = append(m.Lines, []any{"If this was not you, change your master password, make a new recovery key and tell your administrator."})
	s.notifyUser(r.Context(), u.Email, u.Lang, m, "/account#recovery")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type verifyReq struct {
	CurrentAuth string `json:"current_auth"`
}

// apiVerify checks the master password again before a sensitive step in
// the client (export).
func (s *Server) apiVerify(w http.ResponseWriter, r *http.Request) {
	var q verifyReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	if s.checkCurrent(w, r, q.CurrentAuth) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}
}

type eventReq struct {
	Event string `json:"event"`
	Count int    `json:"count"`
}

// events clients report for the audit log (only what happened, never data).
var events = map[string]string{
	"export":       "vault exported (%d items)",
	"export.plain": "vault exported UNENCRYPTED (%d items)",
	"import":       "items imported (%d items)",
}

// maxEvents is how many of them one user may report per hour: each is a line
// in the audit log.
const maxEvents = 60

func (s *Server) apiEvent(w http.ResponseWriter, r *http.Request) {
	var q eventReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	f, ok := events[q.Event]
	if !ok || q.Count < 0 {
		apiError(w, http.StatusBadRequest, "invalid", "Unknown event.")
		return
	}
	if strings.HasPrefix(q.Event, "export") && s.policy(r.Context()).NoExport {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Your administrator does not allow exports."))
		return
	}
	u := userFrom(r)
	// (exports and imports apart: the web vault waits for the report of an
	// export, so that one is refused; an import has happened by now)
	if export := strings.HasPrefix(q.Event, "export"); export && !s.exports.allow(u.ID, s.now(), maxEvents) {
		s.tooManyRequests(w, r)
		return
	} else if !export && !s.imports.allow(u.ID, s.now(), maxEvents) {
		if s.importsMore.allow(u.ID, s.now(), 1) {
			s.audit(r, "vault.import", "user:"+u.Email, "more than %d imports within an hour: further ones are not listed", maxEvents)
		}
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	s.audit(r, "vault."+q.Event, "user:"+u.Email, f, q.Count)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ---- vault data

func (s *Server) apiSync(w http.ResponseWriter, r *http.Request) {
	free, ok := s.bigAnswer(w, r, "sync")
	if !ok {
		return
	}
	defer free()
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	d, err := s.store.SyncData(r.Context(), userFrom(r).ID, max(since, 0))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) apiRevision(w http.ResponseWriter, r *http.Request) {
	rev, err := s.store.CurrentRevision(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"revision": rev})
}

type putItemReq struct {
	VaultID  string `json:"vault_id"`
	Data     string `json:"data"`
	Revision int64  `json:"revision"` // the revision the change is based on; 0 for a new item
	// KeyVersion is the vault key the data is sealed with (older clients
	// send none)
	KeyVersion *int `json:"key_version,omitempty"`
}

type revResp struct {
	Revision int64 `json:"revision"`
}

// vaultErr answers a store error of a vault change.
func (s *Server) vaultErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrStale):
		apiError(w, http.StatusConflict, "stale", s.msg(r, "This was changed on another device in the meantime. Reload and try again."))
	case errors.Is(err, store.ErrStaleKey):
		apiError(w, http.StatusConflict, "stale_key", s.msg(r, "The vault got a new key in the meantime. Reload and try again."))
	case errors.Is(err, store.ErrForbidden):
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "You may not change this vault."))
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", s.msg(r, "Not found."))
	case errors.Is(err, store.ErrItemQuota):
		apiError(w, http.StatusRequestEntityTooLarge, "quota", s.msg(r, "The storage for items is full (%d MB). Delete items you no longer need for good, or ask your administrator for more.", s.policy(r.Context()).ItemsMB))
	default:
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, err.Error()))
	}
}

// itemFormat is the content of items the web vault knows (ITEM_FORMAT in
// static/pz/common.js). The server cannot read items, but it can refuse a
// page that was open since before an update: its editor would write an item
// back without the parts it does not know, such as an SSH key among several
// sign-ins. The extension and the command line keep what they do not know.
const itemFormat = 2

// oldPage answers a change of an item from such a page.
func (s *Server) oldPage(w http.ResponseWriter, r *http.Request) bool {
	if x := sessionFrom(r); x == nil || x.Kind == store.KindExt {
		return false
	}
	if n, err := strconv.Atoi(r.Header.Get("X-PassZit-Items")); err == nil && n >= itemFormat {
		return false
	}
	apiError(w, http.StatusConflict, "old_page", s.msg(r, "PassZit was updated. Reload this page (F5), then make the change again."))
	return true
}

func (s *Server) apiPutItem(w http.ResponseWriter, r *http.Request) {
	if s.oldPage(w, r) {
		return
	}
	var q putItemReq
	if !readJSON(w, r, store.MaxItemData+1024, &q) {
		return
	}
	rev, err := s.store.PutItem(r.Context(), userFrom(r).ID, r.PathValue("id"), q.VaultID, q.Data, q.Revision, q.KeyVersion)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

func (s *Server) itemOp(w http.ResponseWriter, r *http.Request, op func(*Server, *http.Request, int64, string) (int64, error)) {
	rev, err := op(s, r, userFrom(r).ID, r.PathValue("id"))
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

// itemChange runs a trash, restore or purge; in a shared vault the change
// goes to the audit log (other members lose or get back the item).
func (s *Server) itemChange(w http.ResponseWriter, r *http.Request, action, what string, op func(context.Context, int64, string) (int64, store.ItemPlace, error)) {
	id := r.PathValue("id")
	rev, place, err := op(r.Context(), userFrom(r).ID, id)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	if place.Shared {
		s.audit(r, action, "vault:"+place.VaultID, "item %s %s", id, what)
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

func (s *Server) apiTrashItem(w http.ResponseWriter, r *http.Request) {
	s.itemChange(w, r, "item.trash", "moved to the trash", s.store.TrashItem)
}

func (s *Server) apiRestoreItem(w http.ResponseWriter, r *http.Request) {
	s.itemChange(w, r, "item.restore", "restored from the trash", s.store.RestoreItem)
}

func (s *Server) apiPurgeItem(w http.ResponseWriter, r *http.Request) {
	s.itemChange(w, r, "item.purge", "deleted for good", s.store.PurgeItem)
}

type putFolderReq struct {
	Data     string `json:"data"`
	Revision int64  `json:"revision"`
}

func (s *Server) apiPutFolder(w http.ResponseWriter, r *http.Request) {
	var q putFolderReq
	if !readJSON(w, r, store.MaxFolderData+256, &q) {
		return
	}
	rev, err := s.store.PutFolder(r.Context(), userFrom(r).ID, r.PathValue("id"), q.Data, q.Revision)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

func (s *Server) apiDeleteFolder(w http.ResponseWriter, r *http.Request) {
	s.itemOp(w, r, func(s *Server, r *http.Request, u int64, id string) (int64, error) {
		return s.store.DeleteFolder(r.Context(), u, id)
	})
}

type batchReq struct {
	Items []store.NewItem `json:"items"`
}

// apiPutItems creates many items at once (import).
func (s *Server) apiPutItems(w http.ResponseWriter, r *http.Request) {
	const limit = 16 << 20
	size := int64(limit)
	if r.ContentLength >= 0 && r.ContentLength < size {
		size = r.ContentLength // a small import needs no slot
	}
	release, ok := s.bigBody(w, r, size)
	if !ok {
		return
	}
	defer release()
	var q batchReq
	if !readJSON(w, r, limit, &q) {
		return
	}
	rev, err := s.store.PutItems(r.Context(), userFrom(r).ID, q.Items)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}
