package web

import (
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/webauthn"
)

// ---- security keys and passkeys as a second factor (WebAuthn)

// challenges are kept per session for a few minutes; each is used once.
type challengeStore struct {
	mu sync.Mutex
	m  map[string]challenge
}

type challenge struct {
	value   []byte
	purpose string
	expires time.Time
}

func (c *challengeStore) put(session, purpose string, now time.Time) []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]challenge{}
	}
	for k, v := range c.m {
		if now.After(v.expires) {
			delete(c.m, k)
		}
	}
	c.m[session] = challenge{value: b, purpose: purpose, expires: now.Add(5 * time.Minute)}
	return b
}

func (c *challengeStore) take(session, purpose string, now time.Time) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[session]
	delete(c.m, session)
	if !ok || v.purpose != purpose || now.After(v.expires) {
		return nil
	}
	return v.value
}

// relyingParty is the site name keys are bound to (the host) and the
// origins a browser may report.
func (s *Server) relyingParty(r *http.Request) (string, []string) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http" // the loopback development console
	}
	origins := []string{scheme + "://" + r.Host}
	if n, err := s.Network(r.Context()); err == nil && n.PublicURL != "" {
		if u, err := url.Parse(n.PublicURL); err == nil {
			origins = append(origins, u.Scheme+"://"+u.Host)
			if u.Hostname() != host {
				// Signed in through the public address: keys belong to it.
				host = u.Hostname()
				origins = []string{u.Scheme + "://" + u.Host}
			}
		}
	}
	return host, origins
}

type credDesc struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type createOptions struct {
	Challenge string     `json:"challenge"`
	RPID      string     `json:"rp_id"`
	RPName    string     `json:"rp_name"`
	UserID    string     `json:"user_id"`
	UserName  string     `json:"user_name"`
	Algs      []int      `json:"algs"`
	Exclude   []credDesc `json:"exclude"`
}

// A new key is a second factor: adding one needs the master password and a
// factor the account has already (confirmFactor), so neither a browser left
// open nor the password alone can plant one. The challenge is the proof for
// the second request.
func (s *Server) apiKeyRegisterStart(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	var q factorReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(keys) >= store.MaxSecurityKeys { // (before a recovery code is used up)
		apiError(w, http.StatusConflict, "limit", s.msg(r, "at most 10 security keys"))
		return
	}
	// (a key stands in for the code of an app: without an app it is of no use)
	if !s.confirmFactor(w, r, q, "adding a security key", false) {
		return
	}
	rp, _ := s.relyingParty(r)
	o := createOptions{Challenge: webauthn.B64.EncodeToString(s.challenges.put(x.Hash, "register", s.now())), RPID: rp, RPName: "PassZit",
		UserName: u.Email, Algs: webauthn.Algorithms, Exclude: []credDesc{}}
	h := make([]byte, 16)
	_, _ = rand.Read(h)
	o.UserID = webauthn.B64.EncodeToString(h)
	for _, k := range keys {
		o.Exclude = append(o.Exclude, credDesc{Type: "public-key", ID: k.ID})
	}
	writeJSON(w, http.StatusOK, o)
}

type keyRegisterReq struct {
	Name        string                `json:"name"`
	Reg         webauthn.Registration `json:"registration"`
	CurrentAuth string                `json:"current_auth"`
}

func (s *Server) apiKeyRegister(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	var q keyRegisterReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	if x.Kind != store.KindWeb {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Add security keys in the web vault."))
		return
	}
	if !s.checkCurrent(w, r, q.CurrentAuth) {
		return
	}
	ch := s.challenges.take(x.Hash, "register", s.now())
	rp, origins := s.relyingParty(r)
	cred, err := webauthn.VerifyRegistration(q.Reg, ch, rp, origins)
	if err != nil {
		s.log.Info("security key registration refused", "user", u.Email, "err", err)
		apiError(w, http.StatusBadRequest, "invalid", s.msg(r, "The security key could not be registered. Try again."))
		return
	}
	k := store.SecurityKey{ID: webauthn.B64.EncodeToString(cred.ID), Name: q.Name, PublicKey: cred.PublicKey, Alg: cred.Alg, SignCount: cred.SignCount}
	if err := s.store.AddSecurityKey(r.Context(), u.ID, x.Hash, k); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "This took too long. Start again."))
			return
		}
		if errors.Is(err, store.ErrConflict) {
			apiError(w, http.StatusConflict, "exists", s.msg(r, "This security key is registered already."))
			return
		}
		if errors.Is(err, store.ErrTooManyKeys) {
			apiError(w, http.StatusConflict, "limit", s.msg(r, "at most 10 security keys"))
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.key.add", "user:"+u.Email, "security key %q registered", store.FactorName(q.Name))
	// the owner hears of it, in case it was not them
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "A security key was added to your account",
		Lines: [][]any{{"The security key %q was added to your PassZit account as a second factor (from the address %s).", orDefault(store.FactorName(q.Name), "Security key"), clientIP(r)},
			{"If this was not you, remove it under My account → Two-factor sign-in, change your master password and tell your administrator."}}}, "/account#2fa")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type getOptions struct {
	Challenge string     `json:"challenge"`
	RPID      string     `json:"rp_id"`
	Allow     []credDesc `json:"allow"`
}

// apiKeyLoginStart offers the second step with a security key (after the
// master password).
func (s *Server) apiKeyLoginStart(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	// A key stands in for the authenticator code; without a set-up
	// authenticator (a new account, a reset) the setup comes first.
	if !u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enroll", s.msg(r, "Set up two-factor sign-in first."))
		return
	}
	s.offerKeys(w, r, u, x, "login")
}

// offerKeys sends the browser what it needs to ask for one of the user's
// security keys.
func (s *Server) offerKeys(w http.ResponseWriter, r *http.Request, u *store.User, x *store.Session, purpose string) {
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(keys) == 0 {
		apiError(w, http.StatusNotFound, "none", s.msg(r, "You have no security key. Use the code of your authenticator app."))
		return
	}
	rp, _ := s.relyingParty(r)
	o := getOptions{Challenge: webauthn.B64.EncodeToString(s.challenges.put(x.Hash, purpose, s.now())), RPID: rp}
	for _, k := range keys {
		o.Allow = append(o.Allow, credDesc{Type: "public-key", ID: k.ID})
	}
	writeJSON(w, http.StatusOK, o)
}

// verifyKey checks the answer of a security key of the user (nil: refused).
func (s *Server) verifyKey(r *http.Request, u *store.User, q webauthn.Assertion, ch []byte) (*store.SecurityKey, error) {
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	rp, origins := s.relyingParty(r)
	for i := range keys {
		k := &keys[i]
		if k.ID != q.ID {
			continue
		}
		n, err := webauthn.VerifyAssertion(q, webauthn.Credential{PublicKey: k.PublicKey, Alg: k.Alg, SignCount: k.SignCount}, ch, rp, origins)
		if err != nil {
			s.log.Info("security key refused", "user", u.Email, "err", err)
			return nil, nil
		}
		return k, s.store.UseSecurityKey(r.Context(), u.ID, k.ID, n)
	}
	return nil, nil
}

func (s *Server) apiKeyLogin(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		apiError(w, http.StatusUnauthorized, "signed_out", s.msg(r, "The sign-in took too long. Start again."))
		return
	}
	var q webauthn.Assertion
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	if !u.TOTPEnabled {
		apiError(w, http.StatusConflict, "enroll", s.msg(r, "Set up two-factor sign-in first."))
		return
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(u.Email) {
		apiError(w, http.StatusTooManyRequests, "blocked", s.msg(r, "Too many failed attempts. Try again later."))
		return
	}
	ch := s.challenges.take(x.Hash, "login", s.now())
	if ch == nil { // it ran out, or the answer came twice: not a wrong key
		apiError(w, http.StatusConflict, "expired", s.msg(r, "This took too long. Start again."))
		return
	}
	last, ok := s.countMFA(w, r, x)
	if !ok {
		return
	}
	k, err := s.verifyKey(r, u, q, ch)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if k != nil {
		if s.finishLogin(w, r, x, u, "security key "+k.Name) {
			writeJSON(w, http.StatusOK, loginResp{Next: "done"})
		}
		return
	}
	s.guard.fail(r.Context(), ip, u.Email, "security key")
	s.auditAs(r, u.Email, "login.failed", "user:"+u.Email, "security key refused")
	if last {
		s.mfaOver(w, r, x)
		return
	}
	apiError(w, http.StatusUnauthorized, "wrong", s.msg(r, "The security key was not accepted."))
}

type keyRemoveReq struct {
	ID string `json:"id"`
	factorReq
}

// apiKeyRemove removes a security key, with the same proof as adding one.
func (s *Server) apiKeyRemove(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var q keyRemoveReq
	if !readJSON(w, r, 64<<10, &q) {
		return
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !slices.ContainsFunc(keys, func(k store.SecurityKey) bool { return k.ID == q.ID }) {
		s.appError(w, r, store.ErrNotFound)
		return
	}
	if !s.confirmFactor(w, r, q.factorReq, "removing a security key", true) {
		return
	}
	name, err := s.store.DeleteSecurityKey(r.Context(), u.ID, q.ID)
	if err != nil {
		s.appError(w, r, err)
		return
	}
	s.audit(r, "2fa.key.remove", "user:"+u.Email, "security key %q removed", name)
	s.notifyUser(r.Context(), u.Email, u.Lang, mailText{Subject: "A security key was removed from your account",
		Lines: [][]any{{"The security key %q no longer works for your PassZit account (removed from the address %s).", name, clientIP(r)},
			{"If this was not you, change your master password and tell your administrator."}}}, "/account#2fa")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
