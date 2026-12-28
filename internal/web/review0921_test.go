package web

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/crewjam/saml"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/webauthn"
	"github.com/max-zit/passzit/internal/webauthn/webauthntest"
)

func policyForm(extra url.Values) url.Values {
	v := url.Values{"lock_minutes": {"15"}, "clipboard_seconds": {"30"}, "min_password_length": {"12"}, "trash_days": {"30"}, "history_count": {"10"},
		"max_file_mb": {"10"}, "storage_mb": {"500"}, "items_mb": {"250"}, "kdf_m": {"19"}, "kdf_t": {"2"}, "kdf_p": {"1"}}
	for k, x := range extra {
		v[k] = x
	}
	return v
}

func (e *env) fourEyes() {
	e.t.Helper()
	p := DefaultPolicy
	p.KDF, p.FourEyes = fastKDF, true
	if err := e.st.SetSetting(context.Background(), settingPolicy, p); err != nil {
		e.t.Fatal(err)
	}
}

// A1: what a second administrator approves is what happens.
func TestApprovalIsWhatWasShown(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.fourEyes()
	// a value in the address would show nothing of itself: refused everywhere
	for _, p := range []string{"/settings/policy?four_eyes=1", "/settings/email?enabled=on", "/settings/security?session_hours=1", "/users/invite?role=user"} {
		if code, _ := admin.form(p, policyForm(nil)); code != http.StatusBadRequest {
			t.Fatalf("POST %s: %d", p, code)
		}
	}
	if list, _ := e.st.Approvals(ctx); len(list) != 0 {
		t.Fatalf("held: %+v", list)
	}
	// a stored request that would do something else than it says does nothing
	admin.form("/settings/policy", policyForm(url.Values{"four_eyes": {"1"}, "trash_days": {"31"}}))
	list, _ := e.st.Approvals(ctx)
	if len(list) != 1 {
		t.Fatalf("approvals: %+v", list)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE approvals SET changes='[{"label":"Full name","from":"a","to":"b"}]' WHERE id=$1`, list[0].ID); err != nil {
		t.Fatal(err)
	}
	second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	if p := e.srv.policy(ctx); p.TrashDays != 30 || !p.FourEyes {
		t.Fatalf("a request that did not say what it does ran: %+v", p)
	}
	// an honest one runs
	e.clock = e.clock.Add(time.Minute)
	admin.form("/settings/policy", policyForm(url.Values{"four_eyes": {"1"}, "trash_days": {"31"}}))
	list, _ = e.st.Approvals(ctx)
	second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	if p := e.srv.policy(ctx); p.TrashDays != 31 || !p.FourEyes {
		t.Fatalf("the approved change did not run: %+v", p)
	}
}

// A6: switching the notices off or sending them elsewhere waits too, and the
// request never shows the password.
func TestEmailSettingsNeedApproval(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.fourEyes()
	f := url.Values{"enabled": {"on"}, "host": {"mail.example.com"}, "port": {"587"}, "security": {"starttls"}, "username": {"u"}, "password": {"mail-secret-1"},
		"from": {"pz@example.com"}, "to": {"it@example.com"}}
	if code, _ := admin.form("/settings/email", f); code != http.StatusSeeOther {
		t.Fatalf("save: %d", code)
	}
	if s := e.srv.emailSettings(ctx); s.Enabled {
		t.Fatal("changed without approval")
	}
	list, _ := e.st.Approvals(ctx)
	if len(list) != 1 || strings.Contains(fmt.Sprintf("%+v", list), "mail-secret-1") || strings.Contains(fmt.Sprint(list[0].Changes), "enc:") {
		t.Fatalf("approvals %+v", list)
	}
	second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	if s := e.srv.emailSettings(ctx); !s.Enabled || s.Host != "mail.example.com" {
		list, _ = e.st.Approvals(ctx)
		t.Fatalf("not done after the approval: %+v (%s)", s, list[0].Result)
	}
}

// A small change in a long value is seen.
func TestLongChangesAreShown(t *testing.T) {
	var a, b []string
	for i := range 40 {
		a = append(a, fmt.Sprintf("administrator-%d@example.com", i))
	}
	b = append(append(b, a[:39]...), "evil@attacker.example")
	c := settingChanges(mailChanges(EmailSettings{To: a}), mailChanges(EmailSettings{To: b}))
	if len(c) != 1 || c[0].From != "− administrator-39@example.com" || c[0].To != "+ evil@attacker.example" {
		t.Fatalf("list: %+v", c)
	}
	c = settingChanges(mailChanges(EmailSettings{To: a}), mailChanges(EmailSettings{To: append(b[:0:0], append(a, "one@more")...)}))
	if len(c) != 1 || c[0].From != "" || c[0].To != "+ one@more" {
		t.Fatalf("added: %+v", c)
	}
	long := strings.Repeat("(objectClass=user)", 40)
	c = settingChanges(LDAPSettings{UserFilter: "(&" + long + "(mail=%s))"}, LDAPSettings{UserFilter: "(&" + long + "(mail=*))"})
	if len(c) != 1 || !strings.HasSuffix(c[0].From, "(mail=%s))") || !strings.HasSuffix(c[0].To, "(mail=*))") || len(c[0].To) > 100 {
		t.Fatalf("text: %+v", c)
	}
	if c = settingChanges(mailChanges(EmailSettings{To: a}), mailChanges(EmailSettings{To: a})); len(c) != 0 {
		t.Fatalf("nothing changed: %+v", c)
	}
}

// samlIdP is an identity provider of its own address.
type samlIdP struct {
	saml.IdentityProvider
	sp *saml.EntityDescriptor
}

func (p *samlIdP) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	if p.sp == nil {
		return nil, os.ErrNotExist
	}
	return p.sp, nil
}

func (p *samlIdP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return &saml.Session{ID: "s1", NameID: "bob-at-idp", UserName: "bob", UserEmail: "bob@example.com", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "1",
		CustomAttributes: []saml.Attribute{{Name: "email", Values: []saml.AttributeValue{{Type: "xs:string", Value: "bob@example.com"}}}}}
}

// newSAMLIdP makes a provider at the address base (https).
func newSAMLIdP(t *testing.T, base string) *samlIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	md, _ := url.Parse(base + "/metadata")
	sso, _ := url.Parse(base + "/sso")
	idp := &samlIdP{IdentityProvider: saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *md, SSOURL: *sso}}
	idp.ServiceProviderProvider, idp.SessionProvider = idp, idp
	return idp
}

// The same with the cookies of a real browser: the state has to come along
// with a form from another site, and the confirmation to the sign-in page.
func TestSAMLInBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	arrived := make(chan string, 1)
	h := e.srv.Handler()
	console := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			got := r.URL.RawQuery
			if u, err := e.st.UserByEmail(r.Context(), "bob@example.com"); err == nil && ssoConfirmed(r, u) {
				got += " confirmed"
			}
			select {
			case arrived <- got:
			default:
			}
		}
		h.ServeHTTP(w, r)
	}))
	defer console.Close()
	var ready atomic.Pointer[samlIdP]
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ready.Load().ServeSSO(w, r) }))
	defer provider.Close()
	// another name for this computer: another site
	idp := newSAMLIdP(t, strings.Replace(provider.URL, "127.0.0.1", "localhost", 1))
	xmlMD, _ := xml.Marshal(idp.Metadata())
	if code, page := admin.form("/settings/directory/sso", url.Values{"protocol": {"saml"}, "label": {"Company"}, "metadata_xml": {string(xmlMD)}, "email_claim": {"email"}}); code != http.StatusSeeOther {
		t.Fatalf("settings: %d %s", code, page)
	}
	resp, err := console.Client().Get(console.URL + "/login/sso/metadata")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	idp.sp = &saml.EntityDescriptor{}
	if err := xml.NewDecoder(resp.Body).Decode(idp.sp); err != nil {
		t.Fatal(err)
	}
	ready.Store(idp)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--ignore-certificate-errors",
		"--user-data-dir="+browserProfile(t), console.URL+"/login/sso") // #nosec G204 -- the test's own browser and server
	if err := cmd.Start(); err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	select {
	case got := <-arrived:
		if got != "sso=bob%40example.com confirmed" {
			t.Fatalf("the browser came back with %q", got)
		}
	case <-ctx.Done():
		t.Fatal("the browser did not come back")
	}
}

// A2: the answer of the identity provider is a form its own page sends, so it
// comes from another site.
func TestSAMLSignInFromAnotherSite(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	idp := newSAMLIdP(t, "https://idp.example")
	xmlMD, _ := xml.Marshal(idp.Metadata())
	if code, page := admin.form("/settings/directory/sso", url.Values{"protocol": {"saml"}, "label": {"Company"}, "metadata_xml": {string(xmlMD)}, "email_claim": {"email"}, "required": {"1"}}); code != http.StatusSeeOther {
		t.Fatalf("settings: %d %s", code, page)
	}
	if c := e.srv.SSO(ctx); c.Protocol != "saml" {
		t.Fatalf("not saved: %+v", c)
	}
	_, spXML := e.client().get("/login/sso/metadata")
	idp.sp = &saml.EntityDescriptor{}
	if err := xml.Unmarshal([]byte(spXML), idp.sp); err != nil {
		t.Fatalf("metadata of the server: %v", err)
	}
	answer := func(c *client) url.Values {
		t.Helper()
		loc := c.rawGet("/login/sso").Header.Get("Location")
		if !strings.HasPrefix(loc, "https://idp.example/sso?") {
			t.Fatalf("sign-in went to %q", loc)
		}
		w := httptest.NewRecorder()
		idp.ServeSSO(w, httptest.NewRequest(http.MethodGet, loc, nil))
		v := url.Values{}
		for _, m := range regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`).FindAllStringSubmatch(w.Body.String(), -1) {
			v.Set(m[1], html.UnescapeString(m[2]))
		}
		if v.Get("SAMLResponse") == "" {
			t.Fatalf("no answer of the provider: %d %s", w.Code, w.Body)
		}
		return v
	}
	post := func(c *client, path string, v url.Values) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, e.ts.URL+path, strings.NewReader(v.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "https://idp.example")
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("Location")
	}
	c := e.client()
	v := answer(c)
	// somebody else's browser, a changed answer and other paths get nothing
	if _, loc := post(e.client(), "/login/sso/saml", v); strings.Contains(loc, "sso=") {
		t.Fatalf("an answer without the state of the browser: %q", loc)
	}
	bad := url.Values{"RelayState": v["RelayState"], "SAMLResponse": {v.Get("SAMLResponse")[:200] + "AAAA" + v.Get("SAMLResponse")[204:]}}
	if _, loc := post(c, "/login/sso/saml", bad); strings.Contains(loc, "sso=") {
		t.Fatalf("a changed answer: %q", loc)
	}
	for _, p := range []string{"/logout", "/login/sso/saml/", "/login/sso/callback", "/lang", "/api/login"} {
		if code, _ := post(c, p, v); code != http.StatusForbidden {
			t.Fatalf("cross-site POST %s: %d", p, code)
		}
	}
	code, loc := post(c, "/login/sso/saml", v)
	if code != http.StatusSeeOther || loc != "/login?sso=bob%40example.com" {
		t.Fatalf("the signed answer: %d %q", code, loc)
	}
	// with the master password that is the whole sign-in
	a, _ := c.authKey(bob.email, bob.pw)
	var lr loginResp
	c.must("POST", "/api/login", loginReq{Email: bob.email, Auth: a}, &lr)
	if lr.Next != "done" {
		t.Fatalf("after single sign-on: %+v", lr)
	}
}

// A3: a session started from an old one, or from a master password checked a
// moment ago, does not outlive a password change.
func TestSessionAfterPasswordChange(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	u, _ := e.st.UserByEmail(ctx, bob.email)
	a, _ := bob.authKey(bob.email, bob.pw)
	checked, err := e.st.CheckAuth(ctx, bob.email, a)
	if err != nil {
		t.Fatal(err)
	}
	other := e.client()
	other.email, other.pw, other.totp = bob.email, bob.pw, bob.totp
	e.tick()
	other.login()
	list, _ := e.st.UserSessions(ctx, u.ID)
	if len(list) != 2 {
		t.Fatalf("%d sessions", len(list))
	}
	parent := list[0].Hash // the latest: the one that is ended now
	bob.must("POST", "/api/account/password", changePasswordReq{CurrentAuth: a, Keys: bob.newKeys("Bob-Other-Password-33")}, nil)
	n := store.NewSession{UserID: u.ID, Kind: store.KindExt, Stage: store.StageFull, Life: time.Hour}
	n.Parent = parent
	if _, _, err := e.st.StartSession(ctx, n); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("from an ended session: %v", err)
	}
	n.Parent, n.Proof = "", checked.Proof
	if _, _, err := e.st.StartSession(ctx, n); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("with the old password: %v", err)
	}
	if _, err := e.st.PromoteSession(ctx, &store.Session{UserID: u.ID, Proof: checked.Proof}, time.Hour); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("promoted with the old password: %v", err)
	}
	if list, _ = e.st.UserSessions(ctx, u.ID); len(list) != 1 {
		t.Fatalf("%d sessions after the change", len(list))
	}
	// the session that stays may connect the extension
	bob.must("POST", "/api/ext/link", map[string]string{"device": "x"}, nil)
	// a disabled account starts nothing
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET disabled=true WHERE id=$1`, u.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.StartSession(ctx, store.NewSession{UserID: u.ID, Stage: store.StageMFA, Life: time.Hour}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a disabled account: %v", err)
	}
}

// The same in a race: whatever the order, only sessions made after the change
// or kept by it are left, and nothing waits for each other for ever.
func TestSessionRace(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	u, _ := e.st.UserByEmail(ctx, bob.email)
	for i := range 6 {
		old := bob.pw
		a, _ := bob.authKey(bob.email, old)
		checked, err := e.st.CheckAuth(ctx, bob.email, a)
		if err != nil {
			t.Fatal(err)
		}
		_, wait, err := e.st.StartSession(ctx, store.NewSession{UserID: u.ID, Stage: store.StageMFA, Life: time.Hour, Proof: checked.Proof})
		if err != nil {
			t.Fatal(err)
		}
		keys := bob.newKeys(fmt.Sprintf("Bob-Other-Password-%d", i))
		var wg sync.WaitGroup
		wg.Go(func() { _, _ = e.st.PromoteSession(ctx, wait, time.Hour) })
		wg.Go(func() {
			_, _, _ = e.st.StartSession(ctx, store.NewSession{UserID: u.ID, Kind: store.KindExt, Stage: store.StageFull, Life: time.Hour, Proof: checked.Proof})
		})
		bob.must("POST", "/api/account/password", changePasswordReq{CurrentAuth: a, Keys: keys}, nil)
		bob.pw = fmt.Sprintf("Bob-Other-Password-%d", i)
		wg.Wait()
		if list, _ := e.st.UserSessions(ctx, u.ID); len(list) != 1 {
			t.Fatalf("round %d: %d sessions are left", i, len(list))
		}
	}
}

// slowWriter is a client that does not read.
type slowWriter struct {
	*httptest.ResponseRecorder
	started chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func (w *slowWriter) Write(b []byte) (int, error) {
	w.once.Do(func() { w.started <- struct{}{} })
	<-w.gate
	return w.ResponseRecorder.Write(b)
}

// A4: answers waiting for a slow client hold only a few places per user.
func TestFewLargeAnswersAtOnce(t *testing.T) {
	old := answerWait
	answerWait = 200 * time.Millisecond
	defer func() { answerWait = old }()
	e := newEnv(t)
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(t.Context(), admin.email)
	req := func() *http.Request {
		return httptest.NewRequest(http.MethodGet, "/api/sync", nil).WithContext(context.WithValue(t.Context(), ctxUser, u))
	}
	gate, started := make(chan struct{}), make(chan struct{}, answersPerUser)
	var wg sync.WaitGroup
	for range answersPerUser {
		wg.Go(func() {
			e.srv.apiSync(&slowWriter{ResponseRecorder: httptest.NewRecorder(), started: started, gate: gate}, req())
		})
	}
	for range answersPerUser {
		<-started
	}
	if code, _ := admin.do("GET", "/api/sync", nil, nil); code != http.StatusServiceUnavailable {
		t.Fatalf("one more: %d", code)
	}
	if code, _ := admin.do("GET", "/api/revision", nil, nil); code != http.StatusOK {
		t.Fatalf("small answers wait too: %d", code)
	}
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bob.must("GET", "/api/sync", nil, nil)
	close(gate)
	wg.Wait()
	admin.must("GET", "/api/sync", nil, nil)
}

// A7: the reports of a client do not fill the audit log.
func TestEventsAreLimited(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	for range maxEvents {
		admin.must("POST", "/api/account/event", eventReq{Event: "export", Count: 1}, nil)
	}
	for range maxEvents + 5 { // these have happened: not refused, but not all listed
		admin.must("POST", "/api/account/event", eventReq{Event: "import", Count: 1}, nil)
	}
	var n int
	if err := e.st.Pool().QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action='vault.import'`).Scan(&n); err != nil || n != maxEvents+1 {
		t.Fatalf("%d lines (%v)", n, err)
	}
	if code, _ := admin.do("POST", "/api/account/event", eventReq{Event: "export", Count: 1}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("one more: %d", code)
	}
	bob.must("POST", "/api/account/event", eventReq{Event: "import", Count: 1}, nil)
}

// W5: a key answer that came too late is no wrong key, and the fifth wrong one
// ends the sign-in like the fifth wrong code.
func TestKeySignInAttempts(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	origin := e.ts.URL
	cur, _ := admin.authKey(admin.email, admin.pw)
	var o createOptions
	admin.must("POST", "/api/account/keys/start", admin.proof(admin.code()), &o)
	key := webauthntest.New(webauthn.AlgES256)
	admin.must("POST", "/api/account/keys", keyRegisterReq{Name: "Key\u202e\u0007 one", Reg: key.Register(o.RPID, origin, o.Challenge), CurrentAuth: cur}, nil)
	u, _ := e.st.UserByEmail(t.Context(), admin.email)
	if keys, _ := e.st.SecurityKeys(t.Context(), u.ID); len(keys) != 1 || keys[0].Name != "Key one" {
		t.Fatalf("name %+v", keys)
	}
	c := e.client()
	a, _ := c.authKey(admin.email, admin.pw)
	c.must("POST", "/api/login", loginReq{Email: admin.email, Auth: a}, nil)
	for range 8 { // more than any limit
		if code, _ := c.do("POST", "/api/login/key", key.SignIn(o.RPID, origin, o.Challenge), nil); code != http.StatusConflict {
			t.Fatalf("without a challenge: %d", code)
		}
	}
	if n := len(e.srv.guard.users[admin.email]); n != 0 {
		t.Fatalf("%d failed sign-ins", n)
	}
	fake := webauthntest.New(webauthn.AlgES256)
	fake.ID = key.ID
	var g getOptions
	for i := 1; i <= store.MaxMFAAttempts; i++ {
		e.srv.guard = newLoginGuard(e.st, func() time.Time { return e.clock }) // (the guard has limits of its own)
		c.must("POST", "/api/login/key/start", nil, &g)
		code, _ := c.do("POST", "/api/login/key", fake.SignIn(g.RPID, origin, g.Challenge), nil)
		if want := map[bool]int{false: http.StatusUnauthorized, true: http.StatusTooManyRequests}[i == store.MaxMFAAttempts]; code != want {
			t.Fatalf("wrong key %d: %d", i, code)
		}
	}
	if code, _ := c.do("POST", "/api/login/key/start", nil, nil); code != http.StatusUnauthorized {
		t.Fatalf("the sign-in goes on after five wrong keys: %d", code)
	}
}
