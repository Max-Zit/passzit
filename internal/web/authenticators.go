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

// useTOTP accepts a current code of one of the user's authenticator apps,
// once, and returns the app.
func (s *Server) useTOTP(ctx context.Context, userID int64, code string) (*store.Authenticator, bool, error) {
	tf, err := s.store.GetTwoFactor(ctx, userID)
	if err != nil {
		return nil, false, err
	}
	for i := range tf.Apps {
		a := &tf.Apps[i]
		step, good := auth.TOTPVerify(a.Secret, code, s.now(), a.LastStep)
		if !good {
			continue
		}
		ok, err := s.store.UseTOTPStep(ctx, userID, a.ID, step)
		if err != nil || ok {
			return a, ok, err
		}
	}
	return nil, false, nil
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
// first: a recovery code is used up only when it was right.
func (s *Server) confirmFactor(w http.ResponseWriter, r *http.Request, q factorReq, what string) bool {
	u, x := userFrom(r), sessionFrom(r)
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Change the second factor in the web vault."))
		return false
	}
	if !u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enroll", s.msg(r, "Set up two-factor sign-in first."))
		return false
	}
	if !s.checkCurrent(w, r, q.CurrentAuth) {
		return false
	}
	if q.Key != nil {
		ch := s.challenges.take(x.Hash, "confirm", s.now())
		k, err := s.verifyKey(r, u, *q.Key, ch)
		if err != nil {
			s.serverError(w, r, err)
			return false
		}
		if k == nil {
			s.guard.fail(r.Context(), clientIP(r), u.Email, what)
			s.audit(r, "2fa.failed", "user:"+u.Email, "security key refused (%s)", what)
			apiError(w, http.StatusForbidden, "wrong", s.msg(r, "The security key was not accepted."))
			return false
		}
		return true
	}
	ok, _, err := s.checkSecondFactor(r.Context(), u, q.Code)
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	if !ok {
		s.guard.fail(r.Context(), clientIP(r), u.Email, what)
		s.audit(r, "2fa.failed", "user:"+u.Email, "wrong second-factor code (%s)", what)
		apiError(w, http.StatusForbidden, "wrong", s.msg(r, "The code is wrong or was already used."))
		return false
	}
	return true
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
	if !s.confirmFactor(w, r, q, "adding an authenticator app") {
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
		s.guard.fail(r.Context(), clientIP(r), u.Email, "second factor setup")
		apiError(w, http.StatusBadRequest, "wrong", s.msg(r, "The code is wrong. Check that the time of your phone is correct and try again."))
		return
	}
	if !s.pendingApps.drop(x.Hash, secret) { // two requests at once: one app
		apiError(w, http.StatusConflict, "expired", s.msg(r, "This took too long. Start again."))
		return
	}
	if err := s.store.AddAuthenticator(r.Context(), u.ID, q.Name, secret, step); err != nil {
		s.appError(w, r, err)
		return
	}
	name := clip(strings.TrimSpace(q.Name), 60)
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
	if !s.confirmFactor(w, r, q, "removing an authenticator app") {
		return
	}
	name, err := s.store.RemoveAuthenticator(r.Context(), u.ID, id)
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
		err = s.store.RenameAuthenticator(r.Context(), u.ID, id, r.FormValue("name"))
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
	s.audit(r, "2fa.app.rename", "user:"+u.Email, "authenticator app is now called %q", clip(strings.TrimSpace(r.FormValue("name")), 60))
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
