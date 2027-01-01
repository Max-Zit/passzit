package web

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/netacl"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
)

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser).(*store.User)
	return u
}

func sessionFrom(r *http.Request) *store.Session {
	x, _ := r.Context().Value(ctxSession).(*store.Session)
	return x
}

// cookieName: the __Host- prefix makes browsers refuse the cookie unless
// it is Secure, host-only and for path / (not possible on the dev HTTP listener).
func cookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-pzsession"
	}
	return "pzsession"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string, life time.Duration) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: tok, Path: "/", MaxAge: int(life.Seconds()),
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// bearerToken returns the device token of an API request of an extension
// (Authorization: Bearer pzd_…); browsers never add it by themselves, so
// such requests need no CSRF check.
func bearerToken(r *http.Request) string {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		return ""
	}
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer pzd_") {
		return ""
	}
	return strings.TrimPrefix(h, "Bearer ")
}

// idleLimit is the inactivity limit of a session kind.
func (s *Server) idleLimit(ctx context.Context) func(string) time.Duration {
	sec := s.security(ctx)
	return func(kind string) time.Duration {
		if kind == store.KindExt {
			return time.Duration(sec.ExtIdleDays) * 24 * time.Hour
		}
		return time.Duration(sec.IdleMinutes) * time.Minute
	}
}

// loadSession puts the user of a full session into the request context
// (and the session of any stage). Web sessions come from the cookie,
// extension sessions from the Authorization header.
func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		tok, kind := bearerToken(r), store.KindExt
		if tok == "" {
			c, err := r.Cookie(cookieName(r))
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			tok, kind = c.Value, store.KindWeb
		}
		x, err := s.store.SessionByToken(r.Context(), tok, s.idleLimit(r.Context()))
		if err == nil && x.Kind != kind {
			err = store.ErrNotFound // a device token is no cookie and the other way round
		}
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			if kind == store.KindWeb {
				s.clearSessionCookie(w, r)
			}
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, x)
		if x.Stage == store.StageFull {
			u, err := s.store.UserByID(r.Context(), x.UserID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, r, err) // the database: the session stays
				return
			}
			if err != nil || u.Disabled {
				_ = s.store.DeleteSession(r.Context(), x.Hash)
				s.clearSessionCookie(w, r)
				next.ServeHTTP(w, r)
				return
			}
			_ = s.store.TouchSession(r.Context(), x, clientIP(r))
			ctx = context.WithValue(ctx, ctxUser, u)
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireUser sends visitors without a full session to the sign-in.
func (s *Server) requireUser(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r) == nil {
			if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
				return
			}
			http.Error(w, "signed out", http.StatusUnauthorized)
			return
		}
		next(w, r)
	})
}

// requireAPIUser answers JSON requests without a full session with 401.
func (s *Server) requireAPIUser(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if userFrom(r) == nil {
			apiError(w, http.StatusUnauthorized, "signed_out", "You are signed out.")
			return
		}
		next(w, r)
	})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsAdmin() {
			s.forbidden(w, r)
			return
		}
		// An administrator action takes its values from the form alone: a
		// value in the address would be seen neither by the approval of a
		// second administrator nor in what is kept until then.
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.URL.RawQuery != "" {
			http.Error(w, "an administrator action takes no values in its address", http.StatusBadRequest)
			return
		}
		next(w, r)
	}
}

// adminChangeWait is how long a change of an administrator waits for another
// one that is under way.
const adminChangeWait = 20 * time.Second

const msgTurnTaken = "Another change is still being saved. Try again in a moment."

// takeTurn waits until no other change of an administrator runs (see
// adminChange); false: it took too long, or nobody waits for the answer. An
// approved request then goes back to those that wait (handleApprovalDecide).
// Whoever holds the turn must not write to the browser before it is released:
// one that does not read would keep everybody else out (sendLater).
func (s *Server) takeTurn(ctx context.Context) (release func(), ok bool) {
	wait := time.NewTimer(s.turnWait)
	defer wait.Stop()
	select {
	case s.adminTurn <- struct{}{}:
		return func() { <-s.adminTurn }, true
	case <-ctx.Done():
	case <-wait.C:
	}
	if a, ok := ctx.Value(approvedKey{}).(approved); ok && a.noTurn != nil {
		*a.noTurn = true
	}
	return nil, false
}

// heldAnswer keeps an answer until send.
type heldAnswer struct {
	w    http.ResponseWriter
	code int
	body bytes.Buffer
}

func (h *heldAnswer) Header() http.Header { return h.w.Header() }

func (h *heldAnswer) WriteHeader(code int) {
	if h.code == 0 {
		h.code = code
	}
}

func (h *heldAnswer) Write(b []byte) (int, error) {
	h.WriteHeader(http.StatusOK)
	return h.body.Write(b)
}

func (h *heldAnswer) send() {
	if h.code != 0 {
		h.w.WriteHeader(h.code)
	}
	if h.body.Len() > 0 {
		_, _ = h.w.Write(h.body.Bytes())
	}
}

// sendLater sends the answer of a handler only after it returned (and gave
// back the turn it took).
func sendLater(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := &heldAnswer{w: w}
		next(h, r)
		h.send()
	}
}

// adminChange lets one change of an administrator run at a time. Every such
// handler reads the present state, decides from it (does a second
// administrator have to approve this?) and writes; two of them at once would
// decide from what the other one is just replacing. An administrator whose
// role is being taken away could so write it back. The session, the account
// and its role are read again once it is this request's turn.
func (s *Server) adminChange(next http.HandlerFunc) http.HandlerFunc {
	fresh := s.loadSession(s.requireUser(s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		// the one who asked for an approved change may have lost the role
		// since handleApprovalDecide looked
		if a, ok := r.Context().Value(approvedKey{}).(approved); ok && !s.requesterActive(r.Context(), a.by) {
			s.redirectErr(w, r, "/approvals", errRequesterGone)
			return
		}
		next(w, r)
	})))
	return sendLater(func(w http.ResponseWriter, r *http.Request) {
		// the whole form first: a slow sender must not keep the others waiting
		if err := r.ParseForm(); err != nil {
			http.Error(w, "the form cannot be read", http.StatusBadRequest)
			return
		}
		release, ok := s.takeTurn(r.Context())
		if !ok {
			w.Header().Set("Retry-After", "5")
			http.Error(w, s.msg(r, msgTurnTaken), http.StatusServiceUnavailable)
			return
		}
		defer release()
		ctx := context.WithValue(r.Context(), ctxUser, (*store.User)(nil))
		ctx = context.WithValue(ctx, ctxSession, (*store.Session)(nil))
		fresh.ServeHTTP(w, r.WithContext(ctx))
	})
}

// safeNext keeps only local paths (no open redirects).
func safeNext(p string) string {
	// Browsers drop tabs and newlines from URLs, so "/<TAB>/evil.example"
	// would become "//evil.example": refuse every control character.
	if strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return "/vault"
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || p == "/" {
		return "/vault"
	}
	return p
}

// ---- JSON helpers

type apiErr struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

func apiError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, apiErr{Error: code, Message: msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// readJSON decodes a request body of at most max bytes.
func readJSON(w http.ResponseWriter, r *http.Request, max int64, v any) bool {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		apiError(w, http.StatusUnsupportedMediaType, "bad_request", "JSON expected.")
		return false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, max))
	if err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "The request could not be read.")
		return false
	}
	if jsonHasNUL(body) {
		apiError(w, http.StatusBadRequest, "bad_request", badInputMessage)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		apiError(w, http.StatusBadRequest, "bad_request", "The request could not be read.")
		return false
	}
	return true
}

// msg translates a message for the request's language.
func (s *Server) msg(r *http.Request, key string, args ...any) string {
	return translate(s.lang(r, userFrom(r)), key, args...)
}

// ---- pages (the forms are driven by static/pz/auth.js)

type authPage struct {
	Mode      string // setup, login, invite, recover
	NeedToken bool
	Email     string
	Invite    string
	Next      string
	MinLength int
	// KDF is the key derivation of the policy for a new account (JSON).
	KDF string
	// SSOLabel names the identity provider; SSOEmail is the address it
	// confirmed (the master password follows).
	SSOLabel, SSOEmail string
}

func (s *Server) authPage(w http.ResponseWriter, r *http.Request, title string, d *authPage) {
	p := s.policy(r.Context())
	d.MinLength = p.MinPasswordLength
	if d.Mode == "setup" || d.Mode == "invite" {
		b, _ := json.Marshal(p.KDF)
		d.KDF = string(b)
	}
	s.render(w, r, http.StatusOK, "auth", &Page{Title: title, Data: d})
}

func (s *Server) handleSetupPage(w http.ResponseWriter, r *http.Request) {
	if n, err := s.store.UserCount(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	} else if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	s.setupMu.Lock()
	need := s.setupToken != ""
	s.setupMu.Unlock()
	s.authPage(w, r, "Set up PassZit", &authPage{Mode: "setup", NeedToken: need})
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	d := &authPage{Mode: "login", Next: safeNext(r.FormValue("next"))}
	if c := s.SSO(r.Context()); c.Protocol != "" {
		d.SSOLabel = c.label()
		if e := r.FormValue("sso"); e != "" && len(e) < 200 {
			d.SSOEmail = e
		}
	}
	s.authPage(w, r, "Sign in", d)
}

func (s *Server) handleInvitePage(w http.ResponseWriter, r *http.Request) {
	inv, err := s.store.InviteByToken(r.Context(), r.PathValue("token"))
	if err != nil {
		p := &Page{Title: "Invitation", Error: s.msg(r, "This invitation link does not work any more. Ask your administrator for a new one.")}
		s.render(w, r, http.StatusNotFound, "message", p)
		return
	}
	s.authPage(w, r, "Create your account", &authPage{Mode: "invite", Email: inv.Email, Invite: r.PathValue("token")})
}

func (s *Server) handleRecoverPage(w http.ResponseWriter, r *http.Request) {
	s.authPage(w, r, "Recover your account", &authPage{Mode: "recover"})
}

// ---- prelogin, sign-in, second factor

type preloginReq struct {
	Email string `json:"email"`
}

type preloginResp struct {
	KDF  vaultcrypto.KDF `json:"kdf"`
	Salt string          `json:"salt"`
}

// apiPrelogin tells the client how to derive the keys of an address.
func (s *Server) apiPrelogin(w http.ResponseWriter, r *http.Request) {
	var q preloginReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	if !s.guardOK(w, r, "") {
		return
	}
	k, salt, err := s.store.Prelogin(r.Context(), q.Email, s.policy(r.Context()).KDF)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, preloginResp{KDF: k, Salt: salt})
}

// guardOK refuses blocked addresses and throttled users.
func (s *Server) guardOK(w http.ResponseWriter, r *http.Request, email string) bool {
	if until := s.guard.blocked(r.Context(), clientIP(r)); !until.IsZero() {
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts from your address. Try again after %s.", until.Local().Format("15:04")))
		return false
	}
	if s.guard.userThrottled(email) {
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts for this account. Try again later."))
		return false
	}
	return true
}

type loginReq struct {
	Email string `json:"email"`
	Auth  string `json:"auth"`
}

type loginResp struct {
	Next string `json:"next"` // "2fa", "enroll", "done"; "login": sign in on the sign-in page
	// First: nobody signed in to this account before. One that was made from
	// an invitation and had to sign in through the company was not offered a
	// recovery key yet.
	First bool `json:"first,omitempty"`
}

// loginDone answers a complete sign-in; u is the account as it was before.
func loginDone(u *store.User) loginResp {
	return loginResp{Next: "done", First: u.LastLoginAt == nil && !u.HasRecovery}
}

func (s *Server) apiLogin(w http.ResponseWriter, r *http.Request) {
	var q loginReq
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
	var err error
	if store.B64Len(q.Auth) == 32 {
		u, err = s.store.CheckAuth(r.Context(), q.Email, q.Auth)
	} else {
		err = store.ErrNotFound
	}
	release()
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.guard.fail(r.Context(), ip, countedName(q.Email), "master password")
		s.auditAs(r, q.Email, "login.failed", "user:"+q.Email, "wrong e-mail address or master password")
		apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, "Wrong e-mail address or master password."))
		return
	}
	// Company sign-in: single sign-on required, the directory says the
	// account is still active.
	if msg := s.directoryCheck(r, u, true); msg != "" {
		apiError(w, http.StatusForbidden, "directory", msg)
		return
	}
	if s.DevNo2FA {
		x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent(), Proof: u.Proof}
		if s.finishLogin(w, r, x, u, "master password only, test mode") {
			writeJSON(w, http.StatusOK, loginDone(u))
		}
		return
	}
	// The identity provider confirmed the person a moment ago (with its own
	// second factor): with the master password that is enough.
	if c := s.SSO(r.Context()); c.Protocol != "" && !c.RequireTOTP && ssoConfirmed(r, u) && (u.TOTPEnabled || !wantsEnroll(r)) {
		setConfirmedCookie(w, r, "", -1)
		x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent(), Proof: u.Proof}
		if s.finishLogin(w, r, x, u, "single sign-on ("+c.label()+") and master password") {
			writeJSON(w, http.StatusOK, loginDone(u))
		}
		return
	}
	tok, _, err := s.store.StartSession(r.Context(), store.NewSession{UserID: u.ID, Stage: store.StageMFA, Kind: store.KindWeb, Life: store.MFATimeout, IP: ip, UserAgent: r.UserAgent(), Proof: u.Proof})
	if s.sessionRefused(w, r, err) {
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	next := "2fa"
	if !u.TOTPEnabled {
		next = "enroll"
	}
	writeJSON(w, http.StatusOK, loginResp{Next: next})
}

// mfaUser is the user of a verified sign-in waiting for its second factor.
func (s *Server) mfaUser(r *http.Request) (*store.Session, *store.User) {
	x := sessionFrom(r)
	if x == nil || x.Stage != store.StageMFA {
		return nil, nil
	}
	u, err := s.store.UserByID(r.Context(), x.UserID)
	if err != nil || u.Disabled {
		return nil, nil
	}
	return x, u
}

// sessionRefused answers a session that could not start (true: stop). The
// master password may have changed while it was being checked.
func (s *Server) sessionRefused(w http.ResponseWriter, r *http.Request, err error) bool {
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return true
	}
	if err != nil {
		s.serverError(w, r, err)
		return true
	}
	return false
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, x *store.Session, u *store.User, how string) bool {
	// A complete sign-in after single sign-on links the user to that
	// account of the identity provider (only the first time; later ones
	// must be the same account).
	if subject, ok := ssoConfirmation(r, u); ok {
		if err := s.store.LinkSSO(r.Context(), u.ID, subject); errors.Is(err, store.ErrSSOOtherAccount) {
			s.auditAs(r, u.Email, "login.failed", "user:"+u.Email, "single sign-on with another account of the identity provider refused")
			apiError(w, http.StatusForbidden, "sso", s.msg(r, string(errSSOOther)))
			return false
		} else if err != nil {
			s.serverError(w, r, err)
			return false
		}
	}
	sec := s.security(r.Context())
	life := time.Duration(sec.SessionHours) * time.Hour
	tok, err := s.store.PromoteSession(r.Context(), x, life)
	if s.sessionRefused(w, r, err) {
		return false
	}
	s.setSessionCookie(w, r, tok, life)
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.guard.success(u.Email)
	s.auditAs(r, u.Email, "login", "user:"+u.Email, "signed in (%s)", how)
	return true
}

type codeReq struct {
	Code string `json:"code"`
}

func (s *Server) apiLogin2FA(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	var q codeReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	if !u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enroll", s.msg(r, "Set up two-factor sign-in first."))
		return
	}
	last, ok := s.countMFA(w, r, x)
	if !ok {
		return
	}
	res, how, err := s.checkCode(r, u, q.Code, "second factor")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if res == codeBlocked {
		s.mfaOver(w, r, x)
		return
	}
	if res != codeRight {
		s.auditAs(r, u.Email, "login.failed", "user:"+u.Email, "wrong second-factor code")
		if last {
			s.mfaOver(w, r, x)
			return
		}
		apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, res.text()))
		return
	}
	if s.finishLogin(w, r, x, u, how) {
		writeJSON(w, http.StatusOK, loginDone(u))
	}
}

// countMFA counts a second-factor attempt before the code is looked at, so
// parallel guesses share one limit. last reports the last one allowed.
func (s *Server) countMFA(w http.ResponseWriter, r *http.Request, x *store.Session) (last, ok bool) {
	n, err := s.store.CountMFAAttempt(r.Context(), x.Hash)
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return false, false
	case err != nil:
		s.serverError(w, r, err)
		return false, false
	case n > store.MaxMFAAttempts:
		s.mfaOver(w, r, x)
		return false, false
	}
	return n == store.MaxMFAAttempts, true
}

// mfaOver ends a sign-in with too many wrong codes.
func (s *Server) mfaOver(w http.ResponseWriter, r *http.Request, x *store.Session) {
	_ = s.store.DeleteSession(r.Context(), x.Hash)
	if x.Kind == store.KindWeb {
		s.clearSessionCookie(w, r)
	}
	apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts. Try again later."))
}

type enrollResp struct {
	Secret string   `json:"secret"`
	URI    string   `json:"uri"`
	QR     *auth.QR `json:"qr"`
}

// apiEnrollStart begins the mandatory authenticator setup.
func (s *Server) apiEnrollStart(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	if u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enrolled", "Two-factor sign-in is already set up.")
		return
	}
	if !s.mayEnroll(w, r, u) {
		return
	}
	secret, fresh, err := s.store.PendingTOTP(r.Context(), x.Hash, auth.NewTOTPSecret)
	if errors.Is(err, store.ErrNotFound) {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if fresh {
		s.auditAs(r, u.Email, "2fa.setup", "user:"+u.Email, "master password accepted; setup of an authenticator app started")
	}
	uri := auth.TOTPURI(secret, u.Email)
	qr, _ := auth.QRFor(uri)
	writeJSON(w, http.StatusOK, enrollResp{Secret: secret, URI: uri, QR: qr})
}

// mayEnroll: an account that comes through the identity provider sets up an
// authenticator app only after the provider confirmed the person. With the
// master password alone somebody else could add an app of their own and so
// go around the provider for good. Administrators may (the provider can be
// down), and the others hear of it (apiEnrollFinish).
func (s *Server) mayEnroll(w http.ResponseWriter, r *http.Request, u *store.User) bool {
	c, err := s.ssoSettings(r.Context())
	if u.IsAdmin() || ssoConfirmed(r, u) {
		return true
	}
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	if c.Protocol == "" || !u.UsesSSO() {
		return true
	}
	apiError(w, http.StatusForbidden, "sso", s.msg(r, "Sign in with %s first.", c.label()))
	return false
}

type enrollDone struct {
	loginResp
	Codes []string `json:"codes"`
}

func (s *Server) apiEnrollFinish(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	var q codeReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	// an account that has a second factor is asked for it (apiLogin2FA),
	// never here, and a setup has the same limits
	if u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enrolled", "Two-factor sign-in is already set up.")
		return
	}
	if !s.guardOK(w, r, u.Email) || !s.mayEnroll(w, r, u) {
		return
	}
	// (a secret made here was never shown: no code fits it)
	secret, _, err := s.store.PendingTOTP(r.Context(), x.Hash, auth.NewTOTPSecret)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	step, ok := auth.TOTPVerify(secret, q.Code, s.now(), 0)
	if secret == "" || !ok {
		// (not counted for the address: whoever signs in here sees the secret, so
		// there is nothing to guess, and a phone with a wrong clock must not block
		// the office)
		apiError(w, http.StatusBadRequest, "wrong", s.msg(r, "The code is wrong. Check that the time of your phone is correct and try again."))
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.EnableTOTP(r.Context(), u.ID, x.Hash, secret, step, hashed); s.sessionRefused(w, r, err) {
		return
	}
	s.auditAs(r, u.Email, "2fa.enable", "user:"+u.Email, "authenticator app set up")
	if c := s.SSO(r.Context()); c.Protocol != "" && u.UsesSSO() && !ssoConfirmed(r, u) {
		s.notifyAdmins(r.Context(), mailText{Subject: "Authenticator app set up without single sign-on",
			Lines: [][]any{{"The administrator %s set up an authenticator app with the master password only, without %s. If this was not the administrator, reset the two-factor sign-in of the account now.", u.Email, c.label()}}}, "/users")
	}
	if s.finishLogin(w, r, x, u, "new authenticator") {
		writeJSON(w, http.StatusOK, enrollDone{loginResp: loginDone(u), Codes: plain})
	}
}

// ---- account creation: first-run setup and invitations

type setupReq struct {
	Token string `json:"token"`
	store.NewAccount
}

// apiSetup creates the first administrator. It works only while there are
// no users and asks for the one-time token from the server's data
// directory, so nobody else on the network can claim a fresh server.
func (s *Server) apiSetup(w http.ResponseWriter, r *http.Request) {
	// one setup at a time: two at once could both see no users yet
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		apiError(w, http.StatusConflict, "done", s.msg(r, "PassZit is already set up."))
		return
	}
	var q setupReq
	if !readJSON(w, r, 8<<10, &q) {
		return
	}
	if !s.guardOK(w, r, "") {
		return
	}
	if s.setupToken != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(q.Token)), []byte(s.setupToken)) != 1 {
		s.guard.fail(r.Context(), clientIP(r), "", "setup token")
		apiError(w, http.StatusForbidden, "token", s.msg(r, "The setup token is wrong. It is in the file setup-token.txt in the server's data directory."))
		return
	}
	q.Role = store.RoleAdmin
	policyKDF := s.policy(r.Context()).KDF
	q.MinKDF = &policyKDF
	u, err := s.store.CreateAccount(r.Context(), q.NewAccount)
	if err != nil {
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, storeErr(err)))
		return
	}
	s.setupToken = ""
	if s.SetupTokenFile != "" {
		_ = os.Remove(s.SetupTokenFile)
	}
	s.auditAs(r, u.Email, "setup", "user:"+u.Email, "first administrator created")
	s.log.Info("first administrator created", "user", u.Email, "ip", clientIP(r))
	s.afterAccount(w, r, u)
}

// afterAccount continues a new account with the second factor (or, on a
// test server without it, signs in).
func (s *Server) afterAccount(w http.ResponseWriter, r *http.Request, u *store.User) {
	x := &store.Session{UserID: u.ID, IP: clientIP(r), UserAgent: r.UserAgent()}
	if s.DevNo2FA {
		if s.finishLogin(w, r, x, u, "new account, test mode") {
			writeJSON(w, http.StatusOK, loginDone(u))
		}
		return
	}
	tok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, 15*time.Minute, x.IP, x.UserAgent)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, 15*time.Minute)
	writeJSON(w, http.StatusOK, loginResp{Next: "enroll"})
}

type inviteReq struct {
	Invite string `json:"invite"`
	store.NewAccount
}

// apiInvite creates an account from an invitation.
func (s *Server) apiInvite(w http.ResponseWriter, r *http.Request) {
	var q inviteReq
	if !readJSON(w, r, 8<<10, &q) {
		return
	}
	if !s.guardOK(w, r, "") {
		return
	}
	inv, err := s.store.InviteByToken(r.Context(), q.Invite)
	if err != nil {
		s.guard.fail(r.Context(), clientIP(r), "", "invitation")
		apiError(w, http.StatusNotFound, "invite", s.msg(r, "This invitation link does not work any more. Ask your administrator for a new one."))
		return
	}
	if !strings.EqualFold(strings.TrimSpace(q.Email), inv.Email) {
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, "The invitation is for another e-mail address."))
		return
	}
	q.Role, q.InviteID = inv.Role, inv.ID
	policyKDF := s.policy(r.Context()).KDF
	q.MinKDF = &policyKDF
	u, err := s.store.CreateAccount(r.Context(), q.NewAccount)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			err = uiMsg("This invitation link does not work any more. Ask your administrator for a new one.")
		}
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, storeErr(err)))
		return
	}
	s.auditAs(r, u.Email, "user.create", "user:"+u.Email, "account created from the invitation of %s", inv.CreatedBy)
	// The same conditions as at every sign-in: an invitation is no way around
	// the identity provider or the directory.
	if msg := s.directoryCheck(r, u, true); msg != "" {
		s.flash(w, r, "!"+s.msg(r, "Your account is created.")+" "+msg)
		writeJSON(w, http.StatusOK, loginResp{Next: "login"})
		return
	}
	s.afterAccount(w, r, u)
}

// ---- account recovery with the recovery key

type recoverStartReq struct {
	Email        string `json:"email"`
	RecoveryAuth string `json:"recovery_auth"`
	Code         string `json:"code"`
}

type recoverStartResp struct {
	Ticket             string          `json:"ticket"`
	RecoveryWrappedKey string          `json:"recovery_wrapped_key"`
	KDF                vaultcrypto.KDF `json:"kdf"`
}

// recoveryTickets are short-lived proofs that a recovery key (and the
// second factor) were checked; finishing needs one.
type recoveryTicket struct {
	user  int64
	until time.Time
	state string // see store.CheckRecovery
}

var (
	ticketsMu sync.Mutex
	tickets   = map[string]recoveryTicket{}
)

func (s *Server) apiRecoverStart(w http.ResponseWriter, r *http.Request) {
	var q recoverStartReq
	if !readJSON(w, r, 2<<10, &q) {
		return
	}
	q.Email = strings.TrimSpace(q.Email)
	if !s.guardOK(w, r, q.Email) {
		return
	}
	failed := func() {
		s.auditAs(r, q.Email, "recover.failed", "user:"+q.Email, "wrong recovery key or code")
		apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, "The e-mail address, the recovery key or the code is wrong."))
	}
	fail := func() {
		s.guard.fail(r.Context(), clientIP(r), countedName(q.Email), "recovery key")
		failed()
	}
	if store.B64Len(q.RecoveryAuth) != 32 {
		fail()
		return
	}
	release, ok := s.hashGate(w, r)
	if !ok {
		return
	}
	defer release()
	u, state, err := s.store.CheckRecovery(r.Context(), q.Email, q.RecoveryAuth)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		fail()
		return
	}
	if !s.DevNo2FA && u.TOTPEnabled {
		res, _, err := s.checkCode(r, u, q.Code, "recovery key")
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if res != codeRight {
			if res != codeWrong { // (a wrong one is counted already)
				apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, res.text()))
				return
			}
			failed()
			return
		}
	}
	k, err := s.store.AccountKeysOf(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	t := auth.RandomToken(24)
	ticketsMu.Lock()
	for id, x := range tickets {
		if s.now().After(x.until) {
			delete(tickets, id)
		}
	}
	tickets[t] = recoveryTicket{user: u.ID, state: state, until: s.now().Add(10 * time.Minute)}
	ticketsMu.Unlock()
	writeJSON(w, http.StatusOK, recoverStartResp{Ticket: t, RecoveryWrappedKey: k.RecoveryWrappedKey, KDF: s.policy(r.Context()).KDF})
}

type recoverFinishReq struct {
	Ticket string `json:"ticket"`
	store.Keys
}

func (s *Server) apiRecoverFinish(w http.ResponseWriter, r *http.Request) {
	var q recoverFinishReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	ticketsMu.Lock()
	t, ok := tickets[q.Ticket]
	delete(tickets, q.Ticket)
	ticketsMu.Unlock()
	if !ok || s.now().After(t.until) {
		apiError(w, http.StatusUnauthorized, "expired", s.msg(r, "The recovery took too long. Start again."))
		return
	}
	u, err := s.store.UserByID(r.Context(), t.user)
	if err != nil {
		apiError(w, http.StatusUnauthorized, "expired", s.msg(r, "The recovery took too long. Start again."))
		return
	}
	if err := s.store.RecoverMasterKeys(r.Context(), u.ID, q.Keys, t.state); err != nil {
		if errors.Is(err, store.ErrStale) || errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusUnauthorized, "expired", s.msg(r, "The account was changed meanwhile. Start the recovery again."))
			return
		}
		// nothing changed: the ticket works again until its time is over
		ticketsMu.Lock()
		tickets[q.Ticket] = t
		ticketsMu.Unlock()
		if errors.Is(err, auth.ErrBusy) {
			s.busy(w, r)
			return
		}
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, storeErr(err)))
		return
	}
	// (the recovery key and the second factor were right: whoever guessed
	// codes is out)
	s.guard.forgetCodes(u.Email)
	s.revokeTokensAfter(r, u.ID, u.Email)
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "Your PassZit master password was changed",
		Lines: [][]any{{"A new master password was set for your PassZit account with the recovery key (from the address %s). All sessions were signed out.", clientIP(r)},
			{mailEmergencyStays}, {"If this was not you, tell your administrator at once."}}}, "/login")
	s.auditAs(r, u.Email, "recover", "user:"+u.Email, "new master password set with the recovery key; all sessions ended")
	writeJSON(w, http.StatusOK, loginResp{Next: "login"})
}

// ---- sign-out and language

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		if u := userFrom(r); u != nil {
			s.audit(r, "logout", "user:"+u.Email, "signed out")
		}
	}
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLang(w http.ResponseWriter, r *http.Request) {
	l := r.FormValue("lang")
	if !validLang(l) {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: "lang", Value: l, Path: "/", MaxAge: 365 * 86400, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, HttpOnly: true})
	if u := userFrom(r); u != nil {
		_ = s.store.SetLang(r.Context(), u.ID, l)
	}
	back := "/vault"
	if ref, err := urlPath(r.Referer()); err == nil {
		back = safeNext(ref)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---- brute-force protection

// loginGuard counts failed sign-ins per address and per account in
// memory. An address that reaches the limit is blocked in the database
// (so a restart does not release it), each repeated block within a day
// twice as long. An account that fails too often from many addresses is
// only throttled for the window, so a guesser cannot lock a user out for
// long. IPv6 addresses count per /64 (one host usually has a whole /64).
// Loopback is never blocked when it is the real client: the server's own
// console must always work (a request through a trusted proxy is not).
type loginGuard struct {
	store *store.Store
	now   func() time.Time
	cfg   func(ctx context.Context) SecuritySettings

	mu     sync.Mutex
	ips    map[string][]time.Time
	users  map[string][]time.Time
	codes  map[string][]time.Time // wrong second factors, see wrongCode
	warned map[string]time.Time   // the last mail about them
}

const maxBlock = 7 * 24 * time.Hour

// maxTracked bounds the addresses and accounts counted in memory.
const maxTracked = 20000

func newLoginGuard(st *store.Store, now func() time.Time) *loginGuard {
	return &loginGuard{store: st, now: now, ips: map[string][]time.Time{}, users: map[string][]time.Time{}, codes: map[string][]time.Time{}, warned: map[string]time.Time{}}
}

func (g *loginGuard) settings(ctx context.Context) SecuritySettings {
	if g.cfg != nil {
		return g.cfg(ctx)
	}
	x := DefaultSecurity
	if err := g.store.GetSetting(ctx, settingSecurity, &x); err != nil || x.Validate() != nil {
		return DefaultSecurity
	}
	return x
}

func isLoopback(ip string) bool {
	a, ok := netacl.AddrOf(ip)
	return ok && a.IsLoopback()
}

// exempt: the server itself, not a client behind a proxy on it.
func exempt(ctx context.Context, ip string) bool {
	return isLoopback(ip) && !proxiedFrom(ctx)
}

// guardKey is what the guard counts and blocks for an address.
func guardKey(ip string) string {
	a, ok := netacl.AddrOf(ip)
	if !ok {
		return ip
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		return p.String()
	}
	return a.String()
}

func prune(list []time.Time, since time.Time) []time.Time {
	out := list[:0]
	for _, t := range list {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out
}

// trim keeps a counter map bounded: stale entries go first, then any.
func trim(m map[string][]time.Time, since time.Time) {
	if len(m) < maxTracked {
		return
	}
	for k, v := range m {
		if len(prune(v, since)) == 0 {
			delete(m, k)
		}
	}
	for k := range m {
		if len(m) < maxTracked*9/10 {
			break
		}
		delete(m, k)
	}
}

// blocked returns the end of a block of the address. When the database
// cannot tell, the sign-in waits (fail closed) instead of skipping the check.
func (g *loginGuard) blocked(ctx context.Context, ip string) time.Time {
	if exempt(ctx, ip) {
		return time.Time{}
	}
	until, err := g.store.BlockedUntil(ctx, guardKey(ip))
	if err != nil {
		return g.now().Add(time.Minute)
	}
	return until
}

// countedName is the sign-in name failed attempts count for: only an e-mail
// address, since secret links are counted beside the users ("send:<id>") and
// nobody shall close one through the sign-in.
func countedName(email string) string {
	if !strings.Contains(email, "@") {
		return ""
	}
	return email
}

func (g *loginGuard) userThrottled(username string) bool {
	if username == "" {
		return false
	}
	cfg := g.settings(context.Background())
	g.mu.Lock()
	defer g.mu.Unlock()
	k := strings.ToLower(username)
	g.users[k] = prune(g.users[k], g.now().Add(-time.Duration(cfg.WindowMinutes)*time.Minute))
	if len(g.users[k]) == 0 {
		delete(g.users, k)
		return false
	}
	return len(g.users[k]) >= 4*cfg.MaxAttempts
}

func (g *loginGuard) fail(ctx context.Context, ip, username, reason string) {
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	key := guardKey(ip)
	g.mu.Lock()
	if username != "" {
		k := strings.ToLower(username)
		trim(g.users, since)
		g.users[k] = append(prune(g.users[k], since), g.now())
	}
	var block bool
	if !exempt(ctx, ip) {
		trim(g.ips, since)
		g.ips[key] = append(prune(g.ips[key], since), g.now())
		if len(g.ips[key]) >= cfg.MaxAttempts {
			block = true
			delete(g.ips, key)
		}
	}
	g.mu.Unlock()
	if block {
		d := func(strikes int) time.Duration {
			b := time.Duration(cfg.BlockMinutes) * time.Minute
			for i := 1; i < strikes && b < maxBlock; i++ {
				b *= 2
			}
			return min(b, maxBlock)
		}
		_, _ = g.store.BlockIP(ctx, key, d, reason)
		_ = g.store.Audit(ctx, "-", ip, "login.blocked", "ip:"+key, "address blocked after failed sign-ins ("+reason+")")
	}
}

// maxWrongCodes is how many wrong authenticator codes an account takes in 24
// hours. Every guess has a chance with each of its apps, and whoever guesses
// has the password already; recovery codes and security keys work on.
const (
	maxWrongCodes  = 50
	warnWrongCodes = 5 // the user hears of it
)

// wrongCode counts a wrong authenticator code and returns how many there were
// in the last 24 hours, and whether the user should hear of it: once a day
// from the fifth on, and when the apps are closed. A sign-in that works does
// not clear them.
func (g *loginGuard) wrongCode(username string) (n int, warn bool) {
	k, now := strings.ToLower(username), g.now()
	since := now.Add(-24 * time.Hour)
	g.mu.Lock()
	defer g.mu.Unlock()
	trim(g.codes, since)
	g.codes[k] = append(prune(g.codes[k], since), now)
	n = len(g.codes[k])
	if warn = n == maxWrongCodes || n >= warnWrongCodes && !g.warned[k].After(since); warn {
		if len(g.warned) >= maxTracked {
			clear(g.warned)
		}
		g.warned[k] = now
	}
	return n, warn
}

func (g *loginGuard) codesOver(username string) bool {
	k := strings.ToLower(username)
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(prune(slices.Clone(g.codes[k]), g.now().Add(-24*time.Hour))) >= maxWrongCodes
}

// forgetCodes: after a recovery or a reset by an administrator, who guessed is
// out. A new master password alone does not do it: whoever guesses knows the
// present one and could set it again.
func (g *loginGuard) forgetCodes(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.codes, strings.ToLower(username))
	delete(g.warned, strings.ToLower(username))
}

// success clears the failures of the account that signed in. The count of
// the address stays: signing in to one's own account must not reset the
// guesses made from the same address at other accounts.
func (g *loginGuard) success(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.users, strings.ToLower(username))
}

// urlPath returns the path and query of a same-site URL (the Referer).
func urlPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery, nil
	}
	return u.Path, nil
}
