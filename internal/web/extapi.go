package web

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// The browser extensions sign in with the master password (its auth key)
// and the second factor like the web vault, but get a device token instead
// of a cookie: Authorization: Bearer pzd_…. With it they use the same
// /api/… endpoints as the web vault (sync, items, account). The token
// lives for ExtDays and ends earlier after ExtIdleDays without use; users
// see their extensions under My account and can sign them out.

// extRequest reports a request of an extension or the command line, which
// carries no session cookie: an API call with a device token, or the
// sign-in itself (prelogin and login answer with a token in the body and
// set no cookie). Anything with the session cookie is checked for CSRF,
// /api/ext/link of the web vault too.
func extRequest(r *http.Request) bool {
	if _, err := r.Cookie(cookieName(r)); err == nil {
		return false
	}
	if bearerToken(r) != "" {
		return true
	}
	return r.URL.Path == "/api/ext/login" || r.URL.Path == "/api/ext/prelogin"
}

type extLoginReq struct {
	Email  string `json:"email"`
	Auth   string `json:"auth"`
	Device string `json:"device"`
}

type extLoginResp struct {
	Next  string `json:"next"` // "2fa" or "done"
	Token string `json:"token"`
}

func (s *Server) extLife(r *http.Request) time.Duration {
	return time.Duration(s.security(r.Context()).ExtDays) * 24 * time.Hour
}

// apiExtLogin checks the master password of an extension sign-in.
func (s *Server) apiExtLogin(w http.ResponseWriter, r *http.Request) {
	var q extLoginReq
	if !readJSON(w, r, 2<<10, &q) {
		return
	}
	q.Email = strings.TrimSpace(q.Email)
	if !s.guardOK(w, r, q.Email) {
		return
	}
	release, ok := s.hashGate(w, r)
	if !ok {
		return
	}
	ip := clientIP(r)
	var u *store.User
	err := store.ErrNotFound
	if store.B64Len(q.Auth) == 32 {
		u, err = s.store.CheckAuth(r.Context(), q.Email, q.Auth)
	}
	release()
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.guard.fail(r.Context(), ip, countedName(q.Email), "master password (extension)")
		s.auditAs(r, q.Email, "login.failed", "user:"+q.Email, "wrong e-mail address or master password (extension)")
		apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, "Wrong e-mail address or master password."))
		return
	}
	device := strings.TrimSpace(q.Device)
	if device == "" {
		device = "Browser extension"
	}
	if msg := s.directoryCheck(r, u, false); msg != "" {
		apiError(w, http.StatusForbidden, "directory", msg)
		return
	}
	n := store.NewSession{UserID: u.ID, Kind: store.KindExt, Device: device, IP: ip, UserAgent: r.UserAgent()}
	if s.DevNo2FA {
		n.Stage, n.Life = store.StageFull, s.extLife(r)
		tok, _, err := s.store.StartSession(r.Context(), n)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.guard.success(u.Email)
		_ = s.store.MarkLogin(r.Context(), u.ID)
		s.auditAs(r, u.Email, "login", "user:"+u.Email, "extension %q signed in (master password only, test mode)", device)
		writeJSON(w, http.StatusOK, extLoginResp{Next: "done", Token: tok})
		return
	}
	if !u.TOTPEnabled {
		apiError(w, http.StatusForbidden, "enroll", s.msg(r, "Set up two-factor sign-in in the web vault first."))
		return
	}
	n.Stage, n.Life = store.StageMFA, store.MFATimeout
	tok, _, err := s.store.StartSession(r.Context(), n)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, extLoginResp{Next: "2fa", Token: tok})
}

// apiExtLogin2FA finishes an extension sign-in with the second factor; the
// request carries the pending token, the answer the device token.
func (s *Server) apiExtLogin2FA(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil || x.Kind != store.KindExt {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	var q codeReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(u.Email) {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts. Try again later."))
		return
	}
	last, ok := s.countMFA(w, r, x)
	if !ok {
		return
	}
	ok, how, err := s.checkSecondFactor(r.Context(), u, q.Code)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.guard.fail(r.Context(), ip, u.Email, "second factor (extension)")
		s.auditAs(r, u.Email, "login.failed", "user:"+u.Email, "wrong second-factor code (extension)")
		if last {
			s.mfaOver(w, r, x)
			return
		}
		apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, "The code is wrong or was already used."))
		return
	}
	tok, err := s.store.PromoteSession(r.Context(), x, s.extLife(r))
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.guard.success(u.Email)
	s.auditAs(r, u.Email, "login", "user:"+u.Email, "extension %q signed in (%s)", x.Device, how)
	writeJSON(w, http.StatusOK, extLoginResp{Next: "done", Token: tok})
}

// apiExtLink connects the extension of the same browser from the web vault:
// the signed-in, unlocked vault page asks the user, then hands the device
// token to the extension through its bridge on this server's page. The web
// session already passed the second factor, so the extension needs no
// password or code of its own.
func (s *Server) apiExtLink(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Connect the extension in the web vault."))
		return
	}
	var q struct {
		Device string `json:"device"`
	}
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	device := strings.TrimSpace(q.Device)
	if device == "" || len(device) > 80 {
		device = "Browser extension"
	}
	if msg := s.directoryCheck(r, u, false); msg != "" {
		apiError(w, http.StatusForbidden, "directory", msg)
		return
	}
	n := store.NewSession{UserID: u.ID, Kind: store.KindExt, Device: device, IP: clientIP(r), UserAgent: r.UserAgent(), Stage: store.StageFull, Life: s.extLife(r)}
	tok, _, err := s.store.StartSession(r.Context(), n)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "login", "user:"+u.Email, "extension %q connected from the web vault", device)
	writeJSON(w, http.StatusOK, extLoginResp{Next: "done", Token: tok})
}

// apiExtLogout ends the extension's session.
func (s *Server) apiExtLogout(w http.ResponseWriter, r *http.Request) {
	if x := sessionFrom(r); x != nil && x.Kind == store.KindExt {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		if u := userFrom(r); u != nil {
			s.audit(r, "logout", "user:"+u.Email, "extension %q signed out", x.Device)
		}
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleSessionSignout ends one session of the signed-in user (My account).
func (s *Server) handleSessionSignout(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	x, err := s.store.DeleteUserSession(r.Context(), u.ID, r.PathValue("id"))
	if err != nil {
		s.redirectErr(w, r, "/account", "Not found.")
		return
	}
	what := "web session from " + x.IP
	if x.Kind == store.KindExt {
		what = "extension " + x.Device
	}
	s.audit(r, "account.signout", "user:"+u.Email, "signed out %s", what)
	s.redirect(w, r, "/account", "Signed out.")
}
