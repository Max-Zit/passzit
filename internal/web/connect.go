package web

// CONNECT v1: connecting a central console (FullZit) with one click instead
// of copied tokens. FullZit opens /connect in the administrator's browser,
// the administrator allows it with an authenticator code, and the two
// servers exchange a one-time code for the tokens (an OAuth 2.0
// authorization code with PKCE, reduced to what is needed).

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

const (
	connectPath      = "/connect"
	connectCallback  = "/connect/callback"
	connectAPI       = "/api/v1/connect"
	connectTokenAPI  = "/api/v1/connect/token" // #nosec G101 -- a path, not a credential
	connectBadCodes  = 10                      // per address and minute
	connectPageLife  = 15 * time.Minute        // how long a shown page can be allowed
	connectDays      = 365
	connectDaysOther = 90 // the approver signs in through a directory or SSO
	connectPurpose   = "connect.request"
)

// connectReq is a checked request of FullZit. It travels through the page
// sealed with the server's key, never as plain form fields.
type connectReq struct {
	RedirectURI string    `json:"r"`
	Origin      string    `json:"o"`
	Host        string    `json:"h"`
	Name        string    `json:"n"`
	State       string    `json:"s"`
	Challenge   string    `json:"c"`
	PublicKey   string    `json:"k,omitempty"`
	User        int64     `json:"u"`
	At          time.Time `json:"t"`
}

var (
	stateRE     = regexp.MustCompile(`^[A-Za-z0-9_-]{32,200}$`)
	challengeRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	hostRE      = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// webOrigin returns the origin (https://host[:port], punycode, no default
// port) and the host[:port] of an https address without user information.
func webOrigin(u *url.URL) (origin, host string, ok bool) {
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Hostname() == "" {
		return "", "", false
	}
	h := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(h); err == nil {
		if a.Zone() != "" {
			return "", "", false
		}
		if h = a.String(); a.Is6() {
			h = "[" + h + "]"
		}
	} else {
		p, err := idna.Lookup.ToASCII(h)
		if err != nil || !hostRE.MatchString(p) || strings.Contains(p, "..") {
			return "", "", false
		}
		h = p
	}
	port := u.Port()
	if port == "" && strings.HasSuffix(u.Host, ":") {
		return "", "", false
	}
	if port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", "", false
		}
		if n != 443 {
			h += ":" + strconv.Itoa(n)
		}
	}
	return "https://" + h, h, true
}

// typedOrigin reads the address of FullZit as an administrator types it.
func typedOrigin(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" && u.Path != "/" {
		return ""
	}
	o, _, ok := webOrigin(u)
	if !ok {
		return ""
	}
	return o
}

// parseConnect checks everything FullZit sends; anything unknown, repeated
// or wrong is refused. back: the page already opened itself again (b=1).
func parseConnect(raw string) (q connectReq, back, ok bool) {
	if len(raw) > 2000 {
		return q, false, false
	}
	v, err := url.ParseQuery(raw)
	if err != nil {
		return q, false, false
	}
	known := []string{"client", "v", "name", "redirect_uri", "state", "code_challenge", "access", "public_key", "b"}
	for k, x := range v {
		if !slices.Contains(known, k) || len(x) != 1 {
			return q, false, false
		}
	}
	if _, has := v["b"]; has {
		if v.Get("b") != "1" {
			return q, false, false
		}
		back = true
	}
	if v.Get("client") != "fullzit" || v.Get("v") != "1" || v.Get("access") != "read" && v.Get("access") != "read_act" {
		return q, back, false
	}
	q = connectReq{RedirectURI: v.Get("redirect_uri"), State: v.Get("state"), Challenge: v.Get("code_challenge"), PublicKey: v.Get("public_key")}
	if _, has := v["public_key"]; has && !store.PublicKeyOK(q.PublicKey) {
		return q, back, false
	}
	if !stateRE.MatchString(q.State) || !challengeRE.MatchString(q.Challenge) || len(q.RedirectURI) > 300 || strings.ContainsAny(q.RedirectURI, "?#\\") {
		return q, back, false
	}
	u, err := url.Parse(q.RedirectURI)
	if err != nil || u.EscapedPath() != connectCallback {
		return q, back, false
	}
	// (an IPv6 address has no form in the CSP that lets the answer through)
	if q.Origin, q.Host, ok = webOrigin(u); !ok || strings.HasPrefix(q.Host, "[") {
		return q, back, false
	}
	// the name is text of a stranger: short, one line, shown escaped
	q.Name = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !printable(r) {
			return -1
		}
		return r
	}, v.Get("name")))
	if n := []rune(q.Name); len(n) > 60 {
		q.Name = string(n[:60])
	}
	return q, back, true
}

// connectCSP lets the form of this one page end at FullZit: Chrome applies
// form-action to the redirect after a form too.
func connectCSP(origin string) string {

	return strings.Replace(csp, "form-action 'self'", "form-action 'self' "+origin, 1)
}

func (s *Server) connectError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	s.render(w, r, status, "message", &Page{Title: "Connect FullZit", Error: s.msg(r, msg)})
}

type connectData struct {
	Q     connectReq
	Req   string // sealed
	Known bool
	Addr  string // as typed
	// Has2FA: the administrator can confirm with an authenticator code.
	Has2FA bool
	// NoCode: a test server without second factors asks for none.
	NoCode bool
	// AskVaults: FullZit sent a key, so it may be given vaults. Vaults is
	// how many the connection has now; NewKey: the key is another one.
	AskVaults, WantVaults, HadService, NewKey bool
	Vaults                                    int
	Fingerprint                               string
	Days                                      int
	// UnknownProxy: every request seems to come from a proxy PassZit was
	// not told about, so the tokens are bound to that one's address.
	UnknownProxy bool
}

// unknownProxy: the request was forwarded, but not by a trusted proxy.
func unknownProxy(r *http.Request) bool {
	return len(r.Header.Values("X-Forwarded-For")) > 0 && !proxiedFrom(r.Context())
}

// connectKeyFree tells whether the key of a request may be used for its
// address; if not, it answers. FullZit keeps one key per console, also when
// it is opened under another address.
func (s *Server) connectKeyFree(w http.ResponseWriter, r *http.Request, q connectReq) bool {
	if q.PublicKey == "" {
		return true
	}
	host, used, err := s.store.KeyInUse(r.Context(), q.PublicKey, q.Origin)
	switch {
	case err != nil:
		s.serverError(w, r, err)
	case used && host != "":
		s.render(w, r, http.StatusConflict, "message", &Page{Title: "Connect FullZit", Error: s.msg(r, "This FullZit is already connected under the address %s. Open FullZit under that address and press Connect there, or end that connection first under Settings → FullZit connections.", host)})
	case used:
		s.connectError(w, r, http.StatusBadRequest, "This connection request is not valid. Start it again in FullZit.")
	default:
		return true
	}
	return false
}

// handleConnect shows what FullZit asks for (GET /connect).
func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	q, back, ok := parseConnect(r.URL.RawQuery)
	if !ok {
		s.connectError(w, r, http.StatusBadRequest, "This connection request is not valid. Start it again in FullZit.")
		return
	}
	u := userFrom(r)
	if u == nil {
		if !back {
			bounce(w, connectPath+"?"+r.URL.RawQuery+"&b=1")
			return
		}
		s.requireUser(func(http.ResponseWriter, *http.Request) {}).ServeHTTP(w, r)
		return
	}
	if !u.IsAdmin() {
		s.forbidden(w, r)
		return
	}
	if !s.connectKeyFree(w, r, q) {
		return
	}
	q.User, q.At = u.ID, s.now()
	raw, _ := json.Marshal(q)
	s.audit(r, "connect.show", "connection:"+q.Host, "FullZit at %s asks for a connection", q.Origin)
	s.showConnect(w, r, http.StatusOK, &connectData{Q: q, Req: s.store.SealSecret(connectPurpose, string(raw))}, "")
}

// bounce opens a page of this server from this server. The session cookie
// is SameSite=Strict: a browser that comes from FullZit's page does not
// send it, but it does for the page this one opens by itself.
func bounce(w http.ResponseWriter, to string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	to = html.EscapeString(to)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=`+to+`"><title>PassZit</title></head><body><p><a href="`+to+`">Continue</a></p></body></html>`) // #nosec G705 -- a checked path, escaped
}

// handleConnectVaults is the page FullZit links to for sharing vaults.
func (s *Server) handleConnectVaults(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	bounce(w, "/vault?share="+strconv.FormatInt(id, 10))
}

func (s *Server) showConnect(w http.ResponseWriter, r *http.Request, status int, d *connectData, errMsg string) {
	u := userFrom(r)
	c, err := s.store.ConnectionByOrigin(r.Context(), d.Q.Origin)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	d.UnknownProxy, d.NoCode = unknownProxy(r), s.noCode(u)
	d.Has2FA, d.AskVaults, d.Days = u.TOTPEnabled, d.Q.PublicKey != "", s.connectLife(r, u)
	if err == nil {
		d.Known, d.HadService, d.Vaults = true, c.Service, c.Vaults
		d.NewKey = c.Service && c.PublicKey != d.Q.PublicKey
	}
	if d.AskVaults {
		k, _ := b64Decode(d.Q.PublicKey)
		d.Fingerprint = vaultcrypto.Fingerprint(k)
	}
	p := &Page{Title: "Connect FullZit", Data: d}
	if errMsg != "" {
		p.Error = s.msg(r, errMsg)
	}
	w.Header().Set("Content-Security-Policy", connectCSP(d.Q.Origin))
	s.render(w, r, status, "connect", p)
}

// connectLife is how many days the tokens last: less when the approver's
// account belongs to a directory or an identity provider.
func (s *Server) connectLife(r *http.Request, u *store.User) int {
	if u.SSOLinked || s.LDAP(r.Context()).Enabled {
		return connectDaysOther
	}
	return connectDays
}

// openConnect reads the sealed request of the page: only the one this
// server showed this administrator a moment ago.
func (s *Server) openConnect(r *http.Request) (connectReq, bool) {
	var q connectReq
	raw, err := s.store.OpenSecret(connectPurpose, r.PostFormValue("req"))
	if err != nil || raw == "" || json.Unmarshal([]byte(raw), &q) != nil {
		return q, false
	}
	age := s.now().Sub(q.At)
	return q, q.User == userFrom(r).ID && age >= 0 && age <= connectPageLife
}

// handleConnectDecide is Allow or Cancel (POST /connect).
func (s *Server) handleConnectDecide(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	q, ok := s.openConnect(r)
	if !ok {
		s.connectError(w, r, http.StatusBadRequest, "This page is too old. Start the connection again in FullZit.")
		return
	}
	raw, _ := json.Marshal(q)
	d := &connectData{Q: q, Req: s.store.SealSecret(connectPurpose, string(raw)), Addr: strings.TrimSpace(r.PostFormValue("addr")), WantVaults: r.PostFormValue("vaults") == "1"}
	_, err := s.store.ConnectionByOrigin(r.Context(), q.Origin)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.serverError(w, r, err)
		return
	}
	confirmed := known || typedOrigin(d.Addr) == q.Origin
	target := "connection:" + q.Host
	if r.PostFormValue("action") == "cancel" {
		s.audit(r, "connect.cancel", target, "connection with FullZit at %s refused", q.Origin)
		if !confirmed {
			// never a redirect to an address nobody here vouched for
			s.redirect(w, r, "/settings/fullzit", "Cancelled. FullZit got no access.")
			return
		}
		s.connectBack(w, r, q, "error", "access_denied")
		return
	}
	if r.PostFormValue("action") != "allow" {
		s.connectError(w, r, http.StatusBadRequest, "This connection request is not valid. Start it again in FullZit.")
		return
	}
	if !confirmed {
		s.audit(r, "connect.refuse", target, "the typed address is not the one that asks (%s)", q.Origin)
		s.showConnect(w, r, http.StatusBadRequest, d, "This is not the address the request came from. If you did not start this in your own FullZit, somebody may be trying to trick you: press Cancel.")
		return
	}
	if !s.connectKeyFree(w, r, q) {
		return
	}
	if msg, status := s.confirmCode(r, u, r.PostFormValue("code"), "FullZit connection"); msg != "" {
		s.showConnect(w, r, status, d, msg)
		return
	}
	days := s.connectLife(r, u)
	vaults := d.WantVaults && q.PublicKey != ""
	code, err := s.store.NewConnectCode(r.Context(), store.ConnectRequest{Approver: u.ID, RedirectURI: q.RedirectURI, Origin: q.Origin, Host: q.Host,
		Challenge: q.Challenge, PublicKey: q.PublicKey, Vaults: vaults, Days: days})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.allow", target, "FullZit at %s allowed: read counts and states%s, %d days", q.Origin, map[bool]string{true: "; may be given vaults (read only)"}[vaults], days)
	s.connectBack(w, r, q, "code", code)
}

// connectBack sends the browser to FullZit's callback, an address checked
// by parseConnect and known to (or typed by) the administrator.
func (s *Server) connectBack(w http.ResponseWriter, r *http.Request, q connectReq, key, value string) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", connectCSP(q.Origin))
	http.Redirect(w, r, q.RedirectURI+"?"+url.Values{key: {value}, "state": {q.State}}.Encode(), http.StatusSeeOther) // #nosec G710 -- see above
}

// noCode: second factors are off on this test server (--dev-no-2fa) and
// the user has none.
func (s *Server) noCode(u *store.User) bool { return s.DevNo2FA && !u.TOTPEnabled }

// confirmCode checks a current authenticator code of the signed-in user,
// so an open browser alone is not enough. The same limits as the sign-in
// apply to guessing it. msg is empty when the code is right.
func (s *Server) confirmCode(r *http.Request, u *store.User, code, what string) (msg string, status int) {
	if until := s.guard.blocked(r.Context(), clientIP(r)); !until.IsZero() || s.guard.userThrottled(u.Email) {
		return "Too many failed attempts. Try again later.", http.StatusTooManyRequests
	}
	if s.noCode(u) {
		return "", 0
	}
	if !u.TOTPEnabled {
		return "Set up two-factor sign-in with an authenticator app first.", http.StatusBadRequest
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.log.Error("two-factor state", "err", err)
		return "The server had a problem. Try again.", http.StatusInternalServerError
	}
	step, ok := auth.TOTPVerify(tf.Secret, code, s.now(), tf.LastStep)
	if ok {
		ok, _ = s.store.UseTOTPStep(r.Context(), u.ID, step)
	}
	if !ok {
		s.guard.fail(r.Context(), clientIP(r), u.Email, what)
		return "The code is wrong or was already used.", http.StatusBadRequest
	}
	return "", 0
}

// ---- server to server

type connectTokenReq struct {
	Code        string `json:"code"`
	Verifier    string `json:"code_verifier"`
	RedirectURI string `json:"redirect_uri"`
	PublicKey   string `json:"public_key"`
}

type connectService struct {
	Token       string    `json:"token"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
	ShareURL    string    `json:"share_url"`
}

type connectTokenResp struct {
	Product     string          `json:"product"`
	InstanceID  string          `json:"instance_id"`
	ReadToken   string          `json:"read_token"`
	ActionToken *string         `json:"action_token"`
	ExpiresAt   time.Time       `json:"expires_at"`
	Service     *connectService `json:"service"`
}

// v1ConnectToken exchanges a code for the tokens. Everything wrong is one
// and the same answer. Wrong codes have a limit of their own and never
// count toward the address block: the address is FullZit's, and its
// administrators may sign in to PassZit from there.
func (s *Server) v1ConnectToken(w http.ResponseWriter, r *http.Request) {
	ctx, ip, now := r.Context(), clientIP(r), s.now()
	// counted before the check and given back when the code is right, so
	// parallel tries do not pass the limit together
	key := "connect:" + guardKey(ip)
	if ok, wait := s.apiLimits.take(key, now, connectBadCodes); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(wait))
		writeV1Error(w, http.StatusTooManyRequests, "rate_limited", "Too many wrong codes; wait a moment.", "")
		return
	}
	var q connectTokenReq
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<10+1))
	bad := err != nil || len(body) > 4<<10 || json.Unmarshal(body, &q) != nil || q.Code == "" || len(q.Verifier) < 43 || len(q.Verifier) > 128
	var id string
	if !bad {
		// before the exchange: a code must not be used up by a failure here
		if id, err = s.store.InstanceID(ctx); err != nil {
			s.log.Error("instance id", "err", err)
			writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
			return
		}
	}
	var x *store.Exchange
	ended := ""
	if !bad {
		x, ended, err = s.store.ExchangeConnectCode(ctx, q.Code, q.Verifier, q.RedirectURI, q.PublicKey, ip)
		bad = errors.Is(err, store.ErrConnectCode)
	}
	if ended != "" {
		s.auditAs(r, "-", "connect.end", "connection:"+ended, "a connect code was used twice; the connection it made was ended")
		s.notifyAdmins(ctx, mailText{Subject: "A FullZit connection was ended",
			Lines: [][]any{{"The one-time code of the connection with FullZit at %s was used twice, so somebody else may have it. The connection was ended; connect again in FullZit.", ended}}}, "/settings/fullzit")
	}
	if !bad {
		s.apiLimits.give(key, now)
	}
	if bad {
		if ended == "" {
			s.auditAs(r, "-", "connect.refuse", "connection", "a wrong, used or expired connect code was sent")
		}
		writeV1Error(w, http.StatusBadRequest, "invalid_grant", "The code is not valid.", "")
		return
	}
	if err != nil {
		s.log.Error("connect exchange failed", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return
	}
	what := "read counts and states"
	resp := connectTokenResp{Product: "passzit", InstanceID: id, ReadToken: x.ReadToken, ExpiresAt: x.ExpiresAt.UTC()}
	if x.ServiceToken != "" {
		k, _ := b64Decode(x.PublicKey)
		resp.Service = &connectService{Token: x.ServiceToken, Fingerprint: vaultcrypto.Fingerprint(k), ExpiresAt: x.ExpiresAt.UTC(),
			ShareURL: "/connect/vaults/" + strconv.FormatInt(x.ServiceID, 10)}
		what += "; may be given vaults (read only), key " + resp.Service.Fingerprint
	}
	if unknownProxy(r) {
		what += "; the address is that of a proxy PassZit does not know"
	}
	if x.ServiceEnded {
		what += fmt.Sprintf("; its former key ended, %d vault(s) need a new key", x.Vaults)
	}
	s.auditAs(r, x.Approver, "connect.exchange", "connection:"+x.Host, "FullZit at %s connected: %s; tokens only for %s, until %s", x.Origin, what, ip, x.ExpiresAt.UTC().Format("2006-01-02"))
	if x.New {
		s.notifyAdmins(ctx, mailText{Subject: "FullZit was connected",
			Lines: [][]any{{"%s connected FullZit at %s with this PassZit.", x.Approver, x.Origin},
				{"If this was not expected, end the connection under Settings → FullZit connections."}}}, "/settings/fullzit")
	}
	writeJSON(w, http.StatusOK, resp)
}

// v1ConnectEnd ends the connection the read token belongs to.
func (s *Server) v1ConnectEnd(w http.ResponseWriter, r *http.Request, t *store.AdminToken) {
	c, err := s.store.ConnectionByToken(r.Context(), t.ID)
	if errors.Is(err, store.ErrNotFound) {
		writeV1Error(w, http.StatusForbidden, "insufficient_scope", "This token was not made by a connection; an administrator revokes it.", "")
		return
	}
	if err == nil {
		c, err = s.store.EndConnection(r.Context(), c.ID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("ending a connection", "err", err)
		writeV1Error(w, http.StatusInternalServerError, "internal", "Internal error.", "")
		return
	}
	if err == nil {
		s.auditAs(r, "-", "connect.end", "connection:"+c.Host, "ended by FullZit at %s; %d vault(s) need a new key", c.Origin, c.VaultsAffected)
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- Settings → FullZit connections

type connectionsData struct {
	List []store.Connection
	Now  time.Time
}

// Fingerprint is the fingerprint of a connection's key (for the template).
func (d *connectionsData) Fingerprint(pub string) string {
	k, err := b64Decode(pub)
	if err != nil {
		return ""
	}
	return vaultcrypto.Fingerprint(k)
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Connections(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connections", &Page{Title: "FullZit connections", Nav: "settings", Data: &connectionsData{List: list, Now: s.now()}})
}

func (s *Server) handleConnectionEnd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	c, err := s.store.EndConnection(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.redirectErr(w, r, "/settings/fullzit", "The connection has already ended.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.end", "connection:"+c.Host, "connection with FullZit at %s ended; %d vault(s) need a new key", c.Origin, c.VaultsAffected)
	s.redirect(w, r, "/settings/fullzit", "The connection has ended.")
}
