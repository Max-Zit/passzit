package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// ---- secret links (Send): sealed in the browser, the key in the link's
// #fragment, which browsers never send to a server.

type createSendReq struct {
	ID       string `json:"id"`
	Data     string `json:"data"` // base64url of the sealed bytes
	Auth     string `json:"auth,omitempty"`
	Link     string `json:"link,omitempty"` // a value derived from the key in the link
	MaxViews int    `json:"max_views"`
	Hours    int    `json:"hours"`
}

// linkHash is what the server keeps of the value derived from a link's key
// (32 random-looking bytes, so a plain hash is enough); "" stays "".
func linkHash(v string) (string, bool) {
	if v == "" {
		return "", true
	}
	if store.B64Len(v) != 32 {
		return "", false
	}
	h := sha256.Sum256([]byte(v))
	return hex.EncodeToString(h[:]), true
}

func (s *Server) apiCreateSend(w http.ResponseWriter, r *http.Request) {
	p := s.policy(r.Context())
	if p.NoSends {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Your administrator does not allow secret links."))
		return
	}
	if !s.ownActionOK(w, r) {
		return
	}
	var q createSendReq
	limit := int64(p.MaxFileMB)<<20*4/3 + 4096
	release, ok := s.upload(w, r, limit)
	if !ok {
		return
	}
	defer release()
	if !readJSON(w, r, limit, &q) {
		return
	}
	data, err := b64Decode(q.Data)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", "Invalid link data.")
		return
	}
	if q.Hours < 1 || q.Hours > 30*24 {
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, "A link may work for at most 30 days."))
		return
	}
	link, ok := linkHash(q.Link)
	if !ok {
		apiError(w, http.StatusBadRequest, "invalid", "Invalid link data.")
		return
	}
	hash := ""
	if q.Auth != "" {
		if store.B64Len(q.Auth) != 32 {
			apiError(w, http.StatusBadRequest, "invalid", "Invalid password data.")
			return
		}
		free, ok := s.hashGateFor(w, r, "user:"+strconv.FormatInt(userFrom(r).ID, 10), hashesPerUser)
		if !ok {
			return
		}
		hash, err = auth.HashPassword(r.Context(), q.Auth)
		free()
		if err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	u := userFrom(r)
	if err := s.store.CreateSend(r.Context(), u.ID, q.ID, data, hash, link, q.MaxViews, s.now().Add(time.Duration(q.Hours)*time.Hour), int64(p.StorageMB)<<20); err != nil {
		if errors.Is(err, store.ErrQuota) {
			apiError(w, http.StatusRequestEntityTooLarge, "quota", s.msg(r, "Your storage is full (%d MB). Delete files or secret links you no longer need.", p.StorageMB))
			return
		}
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "send.create", "send:"+q.ID, "secret link made (%d bytes, opens %d times, %d hours, password %v)", len(data), q.MaxViews, q.Hours, hash != "")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiSends(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Sends(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if list == nil {
		list = []store.Send{}
	}
	writeJSON(w, http.StatusOK, list)
}

func (s *Server) apiDeleteSend(w http.ResponseWriter, r *http.Request) {
	if !s.ownActionOK(w, r) {
		return
	}
	id := r.PathValue("id")
	if err := s.store.DeleteSend(r.Context(), userFrom(r).ID, id); err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "send.delete", "send:"+id, "secret link deleted")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSendPage is the page a recipient opens (no account needed).
func (s *Server) handleSendPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, http.StatusOK, "send", &Page{Title: "Secret link"})
}

func (s *Server) apiSendState(w http.ResponseWriter, r *http.Request) {
	protected, checked, err := s.store.SendState(r.Context(), r.PathValue("id"))
	if err != nil {
		apiError(w, http.StatusGone, "gone", s.msg(r, "This link does not work any more: it was opened already, ran out or was deleted."))
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"protected": protected, "checked": checked})
}

type openSendReq struct {
	Auth string `json:"auth,omitempty"`
	Link string `json:"link,omitempty"`
}

func (s *Server) apiOpenSend(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts. Try again later."))
		return
	}
	var q openSendReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	id := r.PathValue("id")
	// wrong passwords count per link too, from wherever they come
	if s.guard.userThrottled("send:" + id) {
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts. Try again later."))
		return
	}
	release, ok := s.hashGate(w, r)
	if !ok {
		return
	}
	defer release()
	link, _ := linkHash(q.Link)
	data, left, err := s.store.OpenSend(r.Context(), id, link, func(hash string) (bool, error) {
		return auth.VerifyPassword(r.Context(), hash, q.Auth)
	})
	switch {
	case errors.Is(err, store.ErrLinkCut):
		apiError(w, http.StatusBadRequest, "cut", s.msg(r, "The link is not complete: copy all of it, also the part after #. It was not used up."))
		return
	case errors.Is(err, store.ErrForbidden):
		s.guard.fail(r.Context(), ip, "send:"+id, "secret link password")
		apiError(w, http.StatusForbidden, "wrong", s.msg(r, "The password is wrong."))
		return
	case errors.Is(err, store.ErrGone):
		apiError(w, http.StatusGone, "gone", s.msg(r, "This link does not work any more: it was opened already, ran out or was deleted."))
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}
	s.auditAs(r, "-", "send.open", "send:"+id, "secret link opened (%d openings left)", left)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"data": b64Encode(data), "left": left})
}

// ---- emergency access

func (s *Server) apiEmergency(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	contacts, err := s.store.EmergencyContacts(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	grants, err := s.store.EmergencyGrants(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if contacts == nil {
		contacts = []store.Emergency{}
	}
	if grants == nil {
		grants = []store.Emergency{}
	}
	// the own personal vault key (wrapped by the account key): the browser
	// seals it to a new contact, or again for an old grant
	vid, wrapped, err := s.store.PersonalVaultKey(r.Context(), u.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"contacts": contacts, "grants": grants, "vault": map[string]string{"id": vid, "wrapped_key": wrapped}})
}

type addEmergencyReq struct {
	factorReq
	GranteeID int64  `json:"grantee_id"`
	SealedKey string `json:"sealed_key"`
	WaitDays  int    `json:"wait_days"`
	// KeyKind: "vault" (the personal vault key); empty from a client before
	// 0.9.11, which sealed the account key
	KeyKind string `json:"key_kind,omitempty"`
}

// apiAddEmergency: the contact can get at the personal vault, also after a new
// master password. So it asks for the master password and the second factor
// like the recovery key, and the user hears of it.
func (s *Server) apiAddEmergency(w http.ResponseWriter, r *http.Request) {
	var q addEmergencyReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	if q.CurrentAuth == "" { // a page from before 0.9.23: nobody guesses here
		apiError(w, http.StatusConflict, "old_page", s.msg(r, "PassZit was updated. Reload this page (F5), then make the change again."))
		return
	}
	if !s.confirmFactor(w, r, q.factorReq, "adding an emergency contact", true) {
		return
	}
	u := userFrom(r)
	if q.KeyKind == "" {
		q.KeyKind = store.EmergencyKeyAccount
	}
	if err := s.store.AddEmergency(r.Context(), u.ID, q.GranteeID, q.SealedKey, q.KeyKind, q.WaitDays); err != nil {
		if errors.Is(err, store.ErrConflict) {
			apiError(w, http.StatusConflict, "exists", s.msg(r, "This person is your emergency contact already."))
			return
		}
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency.add", fmt.Sprintf("user:%d", q.GranteeID), "emergency contact added (waiting time %d days)", q.WaitDays)
	who := fmt.Sprintf("user %d", q.GranteeID)
	if g, err := s.store.UserByID(r.Context(), q.GranteeID); err == nil {
		who = g.Email
	}
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "An emergency contact was added to your PassZit account",
		Lines: [][]any{{"%s can now ask for emergency access to your personal vault, with a waiting time of %d days (added from the address %s).", who, q.WaitDays, clientIP(r)},
			{"If this was not you, remove the person under My account → Emergency access, change your master password and tell your administrator."}}}, "/account#emergency")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiEmergencyAction(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var err error
	var what string
	switch r.PathValue("action") {
	case "request":
		// each one sends an e-mail (approve and reject only answer one)
		// (counted apart from requests for access: those must not hold it up)
		if !s.emergencyMails.allow(u.ID, s.now(), maxRequestMails) {
			s.tooManyRequests(w, r)
			return
		}
		err, what = s.store.RequestEmergency(r.Context(), u.ID, id), "emergency access requested; the waiting time runs"
	case "approve":
		err, what = s.store.ApproveEmergency(r.Context(), u.ID, id), "emergency access approved early"
	case "reject":
		err, what = s.store.RejectEmergency(r.Context(), u.ID, id), "emergency access request rejected"
	default:
		err = store.ErrNotFound
	}
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency."+r.PathValue("action"), fmt.Sprintf("emergency:%d", id), "%s", what)
	s.notifyEmergency(r, u, id, r.PathValue("action"))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type resealEmergencyReq struct {
	SealedKey string `json:"sealed_key"`
}

// apiResealEmergency: the grantor's browser seals the personal vault key
// for a grant that still holds the account key (made before 0.9.11).
func (s *Server) apiResealEmergency(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var q resealEmergencyReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	if err := s.store.ResealEmergency(r.Context(), userFrom(r).ID, id, q.SealedKey); err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency.reseal", fmt.Sprintf("emergency:%d", id), "emergency access now holds only the personal vault key")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiDeleteEmergency(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err := s.store.DeleteEmergency(r.Context(), userFrom(r).ID, id); err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency.remove", fmt.Sprintf("emergency:%d", id), "emergency contact removed")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiEmergencyVault(w http.ResponseWriter, r *http.Request) {
	free, ok := s.bigAnswer(w, r, "file")
	if !ok {
		return
	}
	defer free()
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	v, err := s.store.EmergencyOpen(r.Context(), userFrom(r).ID, id)
	if errors.Is(err, store.ErrForbidden) {
		apiError(w, http.StatusForbidden, "waiting", s.msg(r, "The access is not open yet."))
		return
	}
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency.open", fmt.Sprintf("emergency:%d", id), "emergency access used: vault of %s opened", v.Grantor)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

// apiEmergencyFile gives the contact a sealed file of the opened vault.
func (s *Server) apiEmergencyFile(w http.ResponseWriter, r *http.Request) {
	free, ok := s.bigAnswer(w, r, "file")
	if !ok {
		return
	}
	defer free()
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	data, grantor, err := s.store.EmergencyFile(r.Context(), userFrom(r).ID, id, r.PathValue("file"))
	if errors.Is(err, store.ErrForbidden) {
		apiError(w, http.StatusForbidden, "waiting", s.msg(r, "The access is not open yet."))
		return
	}
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	s.audit(r, "emergency.file", fmt.Sprintf("emergency:%d", id), "emergency access used: file %s of %s opened", r.PathValue("file"), grantor)
	sendSealed(w, data)
}

// ---- who used an item of a shared vault

type accessReq struct {
	Action string `json:"action"`
	// Via: "extension", "console" (opened from a MaxZit console such as
	// WatchZit) or "cli" for device tokens; web sessions are always "web".
	Via string `json:"via"`
}

func (s *Server) apiItemAccess(w http.ResponseWriter, r *http.Request) {
	var q accessReq
	if !readJSON(w, r, 256, &q) {
		return
	}
	u := userFrom(r)
	device, via := "", "web"
	if sess := sessionFrom(r); sess != nil {
		if sess.Kind == store.KindExt {
			device, via = sess.Device, "extension"
			if q.Via == "console" || q.Via == "cli" {
				via = q.Via
			}
		} else {
			device = browserOf(sess.UserAgent)
		}
	}
	// Items of personal vaults are not logged; the answer does not tell.
	// Beyond the limit per user and hour, reports are dropped silently.
	if s.accessReports.allow(u.ID, s.now(), maxAccessReports) {
		_ = s.store.LogItemAccess(r.Context(), u.ID, u.Email, r.PathValue("id"), q.Action, clientIP(r), device, via)
	}
	w.WriteHeader(http.StatusNoContent)
}

// maxAccessReports is how many uses of items one user may report per hour.
const maxAccessReports = 600

// maxRequestMails is how many requests that send e-mails (for access, for
// emergency access) one user may make per hour.
const maxRequestMails = 20

// maxOwnActions is how often per hour a user may do what writes a line to the
// audit log and has no other limit (vaults, secret links, quick unlock).
const maxOwnActions = 300

// ownActionOK counts such an action; false: refused and answered.
func (s *Server) ownActionOK(w http.ResponseWriter, r *http.Request) bool {
	if s.ownActions.allow(userFrom(r).ID, s.now(), maxOwnActions) {
		return true
	}
	s.tooManyRequests(w, r)
	return false
}

func (s *Server) tooManyRequests(w http.ResponseWriter, r *http.Request) {
	apiError(w, http.StatusTooManyRequests, "busy", s.msg(r, "You made many requests in the last hour. Try again later."))
}

// rateCounter counts events per user in fixed windows of an hour.
type rateCounter struct {
	mu sync.Mutex
	m  map[int64]rateWindow
}

type rateWindow struct {
	start time.Time
	n     int
}

func (c *rateCounter) allow(user int64, now time.Time, max int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[int64]rateWindow{}
	}
	w := c.m[user]
	if now.Sub(w.start) >= time.Hour || now.Before(w.start) {
		if len(c.m) > 10000 {
			for k, x := range c.m { // forget old windows now and then
				if now.Sub(x.start) >= time.Hour {
					delete(c.m, k)
				}
			}
		}
		w = rateWindow{start: now}
	}
	if w.n >= max {
		return false
	}
	w.n++
	c.m[user] = w
	return true
}

// back takes one count back: what was asked for was refused.
func (c *rateCounter) back(user int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if w := c.m[user]; w.n > 0 {
		w.n--
		c.m[user] = w
	}
}

// browserOf names a browser and system from a User-Agent ("Edge · Windows").
func browserOf(ua string) string {
	b := ""
	for _, c := range []struct{ mark, name string }{{"Edg/", "Edge"}, {"OPR/", "Opera"}, {"Vivaldi", "Vivaldi"}, {"Firefox/", "Firefox"}, {"Chrome/", "Chrome"}, {"Safari/", "Safari"}} {
		if strings.Contains(ua, c.mark) {
			b = c.name
			break
		}
	}
	os := ""
	for _, c := range []struct{ mark, name string }{{"Windows", "Windows"}, {"Android", "Android"}, {"iPhone", "iOS"}, {"iPad", "iOS"}, {"Mac OS X", "macOS"}, {"Linux", "Linux"}} {
		if strings.Contains(ua, c.mark) {
			os = c.name
			break
		}
	}
	switch {
	case b != "" && os != "":
		return b + " · " + os
	case b != "":
		return b
	}
	return os
}

func (s *Server) apiItemAccessLog(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ItemAccessLog(r.Context(), userFrom(r).ID, r.PathValue("id"))
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	if list == nil {
		list = []store.AccessEntry{}
	}
	writeJSON(w, http.StatusOK, list)
}

// ---- four-eyes approval of sensitive administrator actions

type approvedKey struct{}

// needsApproval tells whether an action must wait for a second
// administrator (the policy is on and there is another active one).
func (s *Server) needsApproval(r *http.Request) bool {
	if approvedRun(r) {
		return false
	}
	// (rules that cannot be read are not "no four-eyes principle")
	if p, err := s.policyNow(r.Context()); err == nil && !p.FourEyes {
		return false
	}
	users, err := s.store.Users(r.Context())
	if err != nil {
		return true
	}
	admins := 0
	for _, u := range users {
		if u.Role == store.RoleAdmin && !u.Disabled {
			admins++
		}
	}
	return admins >= 2
}

// holdForApproval stores the request when it needs a second
// administrator; true means it was held (the handler stops).
func (s *Server) holdForApproval(w http.ResponseWriter, r *http.Request, h approval) bool {
	action, summary, back := h.action, h.summary, h.back
	if s.staleApproval(w, r, h.state, back) {
		return true
	}
	// what runs now must be what the second administrator read
	if a, ok := r.Context().Value(approvedKey{}).(approved); ok && !a.same(h) {
		s.log.Warn("an approved request would do something else than it said", "approval", a.id, "action", action)
		s.redirectErr(w, r, back, "This was changed after the request was made, so the request no longer fits. Make the change again.")
		return true
	}
	if !s.needsApproval(r) {
		return false
	}
	if err := r.ParseForm(); err != nil {
		s.redirectErr(w, r, back, "The request could not be read.")
		return true
	}
	// The form may hold secrets (a client secret, a bind password): it is
	// kept sealed with the server key until it runs.
	raw, _ := json.Marshal(r.PostForm)
	form := map[string][]string{"sealed": {s.store.SealSecret("approval.form", string(raw))}}
	id, err := s.store.CreateApproval(r.Context(), store.Approval{Action: action, Summary: summary, Path: r.URL.Path, Form: form, RequestedBy: userFrom(r).Email, Changes: h.changes, State: h.state})
	if err != nil {
		s.serverError(w, r, err)
		return true
	}
	s.audit(r, "approval.request", fmt.Sprintf("approval:%d", id), "%s — waits for a second administrator", summary)
	s.notifyAdmins(r.Context(), mailText{Subject: "A change waits for a second administrator",
		Lines: [][]any{{"%s asks: %s.", userFrom(r).Email, summary}, {"It runs only after a second administrator approves it under Approvals."}}}, "/approvals")
	s.redirect(w, r, back, "A second administrator must approve this under Approvals (within 24 hours).")
	return true
}

type approvalsData struct {
	List []store.Approval
	Me   string
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Approvals(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "approvals", &Page{Title: "Approvals", Nav: "approvals", Data: &approvalsData{List: list, Me: userFrom(r).Email}})
}

func (s *Server) handleApprovalDecide(w http.ResponseWriter, r *http.Request) {
	const back = "/approvals"
	me := userFrom(r).Email
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if r.PathValue("decision") == "reject" {
		a, err := s.store.TakeApproval(r.Context(), id, me, "rejected")
		if err != nil {
			s.redirectErr(w, r, back, "This request is no longer waiting.")
			return
		}
		s.audit(r, "approval.reject", fmt.Sprintf("approval:%d", id), "rejected: %s (requested by %s)", a.Summary, a.RequestedBy)
		s.redirect(w, r, back, "Rejected.")
		return
	}
	if r.PathValue("decision") != "approve" {
		s.notFound(w, r)
		return
	}
	// From here it is finished also when the browser is closed: the request is
	// used up, so its result must be known.
	r = r.WithContext(context.WithoutCancel(r.Context()))
	// the store refuses the requester's own approval (whatever the list shows)
	a, err := s.store.TakeApproval(r.Context(), id, me, "approved")
	if errors.Is(err, store.ErrOwnApproval) {
		s.redirectErr(w, r, back, "You cannot approve your own request.")
		return
	}
	if err != nil {
		s.redirectErr(w, r, back, "This request is no longer waiting.")
		return
	}
	ok, result, page := false, errRequesterGone, []byte(nil)
	if s.requesterActive(r.Context(), a.RequestedBy) {
		var noTurn bool
		ok, result, page = s.replayApproved(r, a, &noTurn)
		if noTurn && s.store.ReopenApproval(r.Context(), id) == nil {
			// nothing was done: it waits again, for anybody to approve
			s.redirectErr(w, r, back, msgTurnTaken)
			return
		}
	}
	_ = s.store.FinishApproval(r.Context(), id, ok, result)
	s.audit(r, "approval.approve", fmt.Sprintf("approval:%d", id), "approved: %s (requested by %s) — %s", a.Summary, a.RequestedBy, result)
	if !ok {
		s.redirectErr(w, r, back, "Approved, but the action failed: "+result)
		return
	}
	if page != nil {
		// the answer is a page to be seen once (an invitation link): the
		// approving administrator gets it
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(page)
		return
	}
	s.redirect(w, r, back, "Approved and done.")
}

// replayApproved runs the stored request as the approving administrator.
// page is what it answered when that was a page and not a redirect; noTurn is
// set when it did not run because another change was still being saved.
func (s *Server) replayApproved(r *http.Request, a *store.Approval, noTurn *bool) (ok bool, result string, page []byte) {
	if s.mux == nil {
		return false, "not available", nil
	}
	var form url.Values
	plain, err := s.store.OpenSecret("approval.form", strings.Join(a.Form["sealed"], ""))
	if err != nil || json.Unmarshal([]byte(plain), &form) != nil {
		return false, "the stored request cannot be read", nil
	}
	body := form.Encode()
	ctx := context.WithValue(r.Context(), approvedKey{}, approved{id: a.ID, by: a.RequestedBy, state: a.State, action: a.Action, summary: a.Summary, changes: a.Changes, noTurn: noTurn})
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, a.Path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// links in the answer and in mails name the address of this console
	req.RemoteAddr, req.Host, req.TLS = r.RemoteAddr, r.Host, r.TLS
	for _, c := range r.Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	msg := ""
	for _, c := range rec.Result().Cookies() {
		if c.Name == flashCookie {
			msg, _ = url.QueryUnescape(c.Value)
		}
	}
	if rec.Code >= 400 && msg == "" && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
		msg = strings.TrimSpace(clip(rec.Body.String(), 200))
	}
	if rec.Code >= 400 || strings.HasPrefix(msg, "!") {
		return false, strings.TrimPrefix(msg, "!"), nil
	}
	if msg == "" {
		msg = "done"
	}
	if rec.Code == http.StatusOK && rec.Body.Len() > 0 {
		page = rec.Body.Bytes()
	}
	return true, msg, page
}

func b64Encode(b []byte) string          { return vaultcrypto.B64.EncodeToString(b) }
func b64Decode(s string) ([]byte, error) { return vaultcrypto.B64.DecodeString(s) }
