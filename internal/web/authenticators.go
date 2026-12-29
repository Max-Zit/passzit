package web

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/webauthn"
)

// Authenticator apps of an account. An app is a second factor: adding or
// removing one needs the master password and a factor the account has already
// (a code of an app, a recovery code or a security key), so neither an open
// browser nor the password alone can plant one.

// codeResult is what became of a second-factor code.
type codeResult int

const (
	codeWrong   codeResult = iota
	codeRight              //
	codeUsed               // right, but used before: not a guess, so not counted
	codeBlocked            // too many wrong ones from the address or for the account
	codeCapped             // authenticator codes are closed for the account today (maxWrongCodes)
	codeClosed             // the same where only these codes are taken
)

func (c codeResult) text() string {
	switch c {
	case codeUsed:
		return "This code was used already. Wait for the next one."
	case codeBlocked:
		return "Too many failed attempts. Try again later."
	case codeClosed:
		return "Too many wrong codes. Try again tomorrow, or after changing your master password."
	case codeCapped:
		return "Too many wrong codes. Use a recovery code or a security key, or try again tomorrow."
	}
	return "The code is wrong or was already used."
}

// checkCode accepts a code of an authenticator app or a recovery code of the
// user, and names it for the audit log. It counts wrong ones.
func (s *Server) checkCode(r *http.Request, u *store.User, code, what string) (codeResult, string, error) {
	return s.tryCode(r, u, code, what, false)
}

// checkApp is checkCode for the authenticator apps only.
func (s *Server) checkApp(r *http.Request, u *store.User, code, what string) (codeResult, string, error) {
	return s.tryCode(r, u, code, what, true)
}

// tryCode is the one place where second-factor codes are compared. The codes
// of an account wait for each other: a wrong one is counted before the next
// is looked at, so many requests at once get no more guesses than the limits
// allow.
func (s *Server) tryCode(r *http.Request, u *store.User, code, what string, appOnly bool) (codeResult, string, error) {
	ctx := r.Context()
	mu := &s.codeLocks[uint64(u.ID)%uint64(len(s.codeLocks))] // #nosec G115 -- ids are positive
	mu.Lock()
	defer mu.Unlock()
	if until := s.guard.blocked(ctx, clientIP(r)); !until.IsZero() || s.guard.userThrottled(u.Email) {
		return codeBlocked, "", nil
	}
	code = strings.TrimSpace(code)
	app := appOnly || len(strings.ReplaceAll(code, " ", "")) == 6
	if app {
		if s.guard.codesOver(u.Email) {
			if appOnly {
				return codeClosed, "", nil
			}
			return codeCapped, "", nil
		}
		a, res, err := s.useTOTP(ctx, u.ID, code)
		if err != nil {
			return codeWrong, "", err
		}
		if a != nil {
			return res, appLabel(a.Name) + " code", nil
		}
	} else if code != "" {
		ok, err := s.store.UseRecoveryCode(ctx, u.ID, code)
		if err != nil {
			return codeWrong, "", err
		}
		if ok {
			return codeRight, "recovery code", nil
		}
	}
	s.guard.fail(ctx, clientIP(r), u.Email, what)
	if !app {
		return codeWrong, "", nil
	}
	if n, warn := s.guard.wrongCode(u.Email); warn {
		// whoever gets this far has the password already
		s.notifyUser(ctx, u.Email, u.Lang, mailText{Subject: "Wrong sign-in codes for your PassZit account",
			Lines: [][]any{{"%d wrong two-factor codes were entered for your PassZit account (the last one from the address %s).", n, clientIP(r)},
				{"Whoever did this knows your master password or your recovery key, or sits at a browser you left signed in. If it was not you, change your master password now and tell your administrator."}}}, "/account")
	}
	return codeWrong, "", nil
}

// useTOTP accepts a current code of one of the user's authenticator apps,
// once, and returns the app (nil: the code fits none).
func (s *Server) useTOTP(ctx context.Context, userID int64, code string) (*store.Authenticator, codeResult, error) {
	tf, err := s.store.GetTwoFactor(ctx, userID)
	if err != nil {
		return nil, codeWrong, err
	}
	var used *store.Authenticator
	for i := range tf.Apps {
		a := &tf.Apps[i]
		if step, good := auth.TOTPVerify(a.Secret, code, s.now(), a.LastStep); good {
			ok, err := s.store.UseTOTPStep(ctx, userID, a.ID, step)
			if err != nil {
				return nil, codeWrong, err
			}
			if ok {
				return a, codeRight, nil
			}
		}
		if _, was := auth.TOTPVerify(a.Secret, code, s.now(), 0); was {
			used = a
		}
	}
	return used, codeUsed, nil
}

// appLabel names an app in the audit log.
func appLabel(name string) string {
	if name == "" {
		return "authenticator app"
	}
	return "authenticator app " + strconv.Quote(name)
}

// pendingApps keeps the secrets of apps being added: one per session, for a
// few minutes, in memory only.
type pendingApps struct {
	mu sync.Mutex
	m  map[string]pendingApp
}

type pendingApp struct {
	secret  string
	tries   int
	expires time.Time
}

const pendingAppLife = 10 * time.Minute

func (p *pendingApps) put(session, secret string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]pendingApp{}
	}
	for k, v := range p.m {
		if now.After(v.expires) {
			delete(p.m, k)
		}
	}
	p.m[session] = pendingApp{secret: secret, expires: now.Add(pendingAppLife)}
}

func (p *pendingApps) get(session string, now time.Time) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.m[session]
	if !ok || now.After(v.expires) {
		return ""
	}
	return v.secret
}

// wrong counts a wrong code for the secret, which is given up after a few.
// (Whoever has the session has the secret: nothing can be guessed here, and
// a phone with a wrong clock must not block the address of the office.)
func (p *pendingApps) wrong(session string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v, ok := p.m[session]; ok {
		if v.tries++; v.tries >= 10 {
			delete(p.m, session)
			return
		}
		p.m[session] = v
	}
}

// drop forgets the secret; false when another request took it before.
func (p *pendingApps) drop(session, secret string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if v, ok := p.m[session]; !ok || v.secret != secret {
		return false
	}
	delete(p.m, session)
	return true
}

// factorReq is the proof for a change of the second factor.
type factorReq struct {
	CurrentAuth string              `json:"current_auth"`
	Code        string              `json:"code,omitempty"`
	Key         *webauthn.Assertion `json:"key,omitempty"`
}

// confirmFactor checks the master password and an existing second factor of
// the signed-in user, with the limits of the sign-in. The password comes
// first: a recovery code is used up only when it was right. An account
// without a second factor (single sign-on) confirms with the password alone
// where bare allows it.
func (s *Server) confirmFactor(w http.ResponseWriter, r *http.Request, q factorReq, what string, bare bool) bool {
	_, ok := s.confirmFactorHash(w, r, q, what, bare)
	return ok
}

// confirmFactorHash is confirmFactor and returns the stored hash the password
// was checked against.
func (s *Server) confirmFactorHash(w http.ResponseWriter, r *http.Request, q factorReq, what string, bare bool) (checked string, ok bool) {
	u, x := userFrom(r), sessionFrom(r)
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Change the second factor in the web vault."))
		return "", false
	}
	if !u.TOTPEnabled && !bare {
		apiError(w, http.StatusConflict, "enroll", s.msg(r, "Set up two-factor sign-in first."))
		return "", false
	}
	if u.TOTPEnabled && q.Key == nil && strings.TrimSpace(q.Code) == "" {
		// nobody guesses here (a page from before an update sends none)
		apiError(w, http.StatusForbidden, "code", s.msg(r, "Enter a code from one of your authenticator apps."))
		return "", false
	}
	if checked, ok = s.checkCurrentHash(w, r, q.CurrentAuth); !ok {
		return "", false
	}
	if !u.TOTPEnabled {
		return checked, true
	}
	if q.Key != nil {
		ch := s.challenges.take(x.Hash, "confirm", s.now())
		k, err := s.verifyKey(r, u, *q.Key, ch)
		if err != nil {
			s.serverError(w, r, err)
			return "", false
		}
		if k == nil {
			s.guard.fail(r.Context(), clientIP(r), u.Email, what)
			s.audit(r, "2fa.failed", "user:"+u.Email, "security key refused (%s)", what)
			apiError(w, http.StatusForbidden, "wrong", s.msg(r, "The security key was not accepted."))
			return "", false
		}
		return checked, true
	}
	res, _, err := s.checkCode(r, u, q.Code, what)
	if err != nil {
		s.serverError(w, r, err)
		return "", false
	}
	if res != codeRight {
		s.audit(r, "2fa.failed", "user:"+u.Email, "wrong second-factor code (%s)", what)
		apiError(w, http.StatusForbidden, "wrong", s.msg(r, res.text()))
		return "", false
	}
	return checked, true
}

// apiFactorKeyStart offers a security key instead of a code for confirmFactor.
func (s *Server) apiFactorKeyStart(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Change the second factor in the web vault."))
		return
	}
	s.offerKeys(w, r, u, x, "confirm")
}

// apiAppStart makes the secret of a further authenticator app.
func (s *Server) apiAppStart(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	var q factorReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	// (before a recovery code is used up for nothing)
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(tf.Apps) >= store.MaxAuthenticators {
		s.appError(w, r, store.ErrConflict)
		return
	}
	if !s.confirmFactor(w, r, q, "adding an authenticator app", false) {
		return
	}
	secret := auth.NewTOTPSecret()
	s.pendingApps.put(x.Hash, secret, s.now())
	uri := auth.TOTPURI(secret, u.Email)
	qr, _ := auth.QRFor(uri)
	writeJSON(w, http.StatusOK, enrollResp{Secret: secret, URI: uri, QR: qr})
}

type appFinishReq struct {
	Name string `json:"name"`
	Code string `json:"code"`
}

// apiAppFinish adds the app once a code proves that it holds the secret.
func (s *Server) apiAppFinish(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	var q appFinishReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Change the second factor in the web vault."))
		return
	}
	if !s.guardOK(w, r, u.Email) {
		return
	}
	secret := s.pendingApps.get(x.Hash, s.now())
	if secret == "" {
		apiError(w, http.StatusConflict, "expired", s.msg(r, "This took too long. Start again."))
		return
	}
	step, ok := auth.TOTPVerify(secret, q.Code, s.now(), 0)
	if !ok {
		s.pendingApps.wrong(x.Hash)
		apiError(w, http.StatusBadRequest, "wrong", s.msg(r, "The code is wrong. Check that the time of your phone is correct and try again."))
		return
	}
	if !s.pendingApps.drop(x.Hash, secret) { // two requests at once: one app
		apiError(w, http.StatusConflict, "expired", s.msg(r, "This took too long. Start again."))
		return
	}
	if err := s.store.AddAuthenticator(r.Context(), u.ID, x.Hash, q.Name, secret, step); err != nil {
		s.appError(w, r, err)
		return
	}
	name := store.FactorName(q.Name)
	s.audit(r, "2fa.app.add", "user:"+u.Email, "%s added", appLabel(name))
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "An authenticator app was added to your account",
		Lines: [][]any{{"The authenticator app %q was added to your PassZit account as a second factor (from the address %s).", orDefault(name, translate(u.Lang, "Authenticator app")), clientIP(r)},
			{"If this was not you, remove it under My account → Two-factor sign-in, change your master password and tell your administrator."}}}, "/account#2fa")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// apiAppRemove removes an app, for example of a lost phone.
func (s *Server) apiAppRemove(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var q factorReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		s.appError(w, r, store.ErrNotFound)
		return
	}
	// what cannot work is said before a recovery code is used up
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine := false
	for _, a := range tf.Apps {
		mine = mine || a.ID == id
	}
	if !mine {
		s.appError(w, r, store.ErrNotFound)
		return
	}
	if len(tf.Apps) == 1 {
		s.appError(w, r, store.ErrLastAuthenticator)
		return
	}
	if !s.confirmFactor(w, r, q, "removing an authenticator app", false) {
		return
	}
	name, err := s.store.RemoveAuthenticator(r.Context(), u.ID, sessionFrom(r).Hash, id)
	if err != nil {
		s.appError(w, r, err)
		return
	}
	s.audit(r, "2fa.app.remove", "user:"+u.Email, "%s removed", appLabel(name))
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "An authenticator app was removed from your account",
		Lines: [][]any{{"The authenticator app %q no longer works for your PassZit account (removed from the address %s).", orDefault(name, translate(u.Lang, "Authenticator app")), clientIP(r)},
			{"If this was not you, change your master password and tell your administrator."}}}, "/account#2fa")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// handleAppRename names an app; a name proves nothing, so no code is asked.
func (s *Server) handleAppRename(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err == nil {
		err = s.store.RenameAuthenticator(r.Context(), u.ID, id, r.PostFormValue("name"))
	} else {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		s.redirectErr(w, r, "/account", "Not found.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.app.rename", "user:"+u.Email, "authenticator app is now called %q", store.FactorName(r.PostFormValue("name")))
	s.redirect(w, r, "/account#2fa", "Saved.")
}

func (s *Server) appError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		apiError(w, http.StatusNotFound, "not_found", s.msg(r, "Not found."))
	case errors.Is(err, store.ErrLastAuthenticator):
		apiError(w, http.StatusConflict, "last", s.msg(r, "This is your only authenticator app. Add another one first."))
	case errors.Is(err, store.ErrConflict):
		apiError(w, http.StatusConflict, "limit", s.msg(r, "You have %d authenticator apps, which is the most possible. Remove one first.", store.MaxAuthenticators))
	default:
		s.serverError(w, r, err)
	}
}
