package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
	"github.com/max-zit/passzit/internal/webauthn"
	"github.com/max-zit/passzit/internal/webauthn/webauthntest"
)

// Tests of the sign-in protections (group A of the 0.9.11 review).

// doHdr sends a JSON request with extra headers and returns the status.
func (c *client) doHdr(method, path string, hdr map[string]string, body any) int {
	c.e.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, c.e.ts.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if method != http.MethodGet {
		req.Header.Set("Origin", c.e.ts.URL)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// A1: a new security key needs the master password; the owner gets mail.
func TestKeyRegistrationNeedsPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var mu sync.Mutex
	var mails []string
	e.srv.MailSender = func(to []string, subject, body string) error {
		mu.Lock()
		defer mu.Unlock()
		mails = append(mails, strings.Join(to, ",")+"|"+subject+"|"+body)
		return nil
	}
	if err := e.st.SetSetting(ctx, settingEmail, EmailSettings{Enabled: true, Host: "smtp.example", Port: 587, Security: "starttls", From: "pz@example.com"}); err != nil {
		t.Fatal(err)
	}
	admin := e.setupAdmin()
	// a session alone (a browser left open) gets no challenge
	if code, _ := admin.do("POST", "/api/account/keys/start", factorReq{}, nil); code != http.StatusForbidden {
		t.Fatalf("start without the master password: %d", code)
	}
	if code, _ := admin.do("POST", "/api/account/keys/start", factorReq{CurrentAuth: b64(vaultcrypto.Random(32)), Code: admin.code()}, nil); code != http.StatusForbidden {
		t.Fatalf("start with a wrong master password: %d", code)
	}
	cur, _ := admin.authKey(admin.email, admin.pw)
	// the password alone neither: the new key would then prove the next change
	if code, _ := admin.do("POST", "/api/account/keys/start", factorReq{CurrentAuth: cur}, nil); code != http.StatusForbidden {
		t.Fatalf("start with the master password alone: %d", code)
	}
	var o createOptions
	admin.must("POST", "/api/account/keys/start", admin.proof(admin.code()), &o)
	key := webauthntest.New(webauthn.AlgES256)
	// the registration itself needs it too
	if code, _ := admin.do("POST", "/api/account/keys", keyRegisterReq{Name: "Planted", Reg: key.Register(o.RPID, e.ts.URL, o.Challenge)}, nil); code != http.StatusForbidden {
		t.Fatalf("registration without the master password: %d", code)
	}
	if keys, _ := e.st.SecurityKeys(ctx, 1); len(keys) != 0 {
		t.Fatal("key added without the master password")
	}
	admin.must("POST", "/api/account/keys/start", admin.proof(admin.code()), &o)
	admin.must("POST", "/api/account/keys", keyRegisterReq{Name: "YubiKey", Reg: key.Register(o.RPID, e.ts.URL, o.Challenge), CurrentAuth: cur}, nil)
	for i := 0; ; i++ {
		mu.Lock()
		got := strings.Join(mails, "\n")
		mu.Unlock()
		if strings.Contains(got, "admin@example.com|[PassZit] A security key was added to your account|") && strings.Contains(got, `"YubiKey"`) {
			break
		}
		if i > 200 {
			t.Fatalf("no mail about the new key: %q", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A2: resetting two-factor sign-in removes security keys and unlock keys;
// a key never signs in an account without the authenticator set up.
func TestResetTwoFactorRemovesKeys(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	u, _ := e.st.UserByEmail(ctx, bob.email)
	if err := e.st.AddSecurityKey(ctx, u.ID, "", store.SecurityKey{ID: "lost-key", Name: "Lost", PublicKey: []byte{1}, Alg: -7}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddUnlockKey(ctx, u.ID, store.UnlockKey{ID: "lost-unlock", Salt: "c2FsdA", Wrapped: "d3JhcA"}); err != nil {
		t.Fatal(err)
	}
	if code, page := admin.get(fmt.Sprintf("/users/%d", u.ID)); code != http.StatusOK || !strings.Contains(page, "/reset-2fa") {
		t.Fatalf("user page: %d", code)
	}
	if code, _ := admin.form(fmt.Sprintf("/users/%d/reset-2fa", u.ID), nil); code != http.StatusSeeOther {
		t.Fatalf("reset: %d", code)
	}
	keys, _ := e.st.SecurityKeys(ctx, u.ID)
	unlock, _ := e.st.UnlockKeys(ctx, u.ID)
	if len(keys) != 0 || len(unlock) != 0 {
		t.Fatalf("after the reset: %d security keys, %d unlock keys", len(keys), len(unlock))
	}
	// a key that is there anyway (planted before) does not replace the setup
	_ = e.st.AddSecurityKey(ctx, u.ID, "", store.SecurityKey{ID: "planted", Name: "Planted", PublicKey: []byte{1}, Alg: -7})
	c := e.client()
	a, _ := c.authKey(bob.email, bob.pw)
	var lr loginResp
	c.must("POST", "/api/login", map[string]string{"email": bob.email, "auth": a}, &lr)
	if lr.Next != "enroll" {
		t.Fatalf("after the reset: %+v", lr)
	}
	if code, _ := c.do("POST", "/api/login/key/start", nil, nil); code != http.StatusConflict {
		t.Fatalf("key sign-in without an authenticator: %d", code)
	}
}

// A3: one's own successful sign-in does not reset the count of the address.
func TestSignInSuccessKeepsAddressCount(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.ip = "10.9.9.9"
	x := e.client()
	wrong := b64(vaultcrypto.Random(32))
	for i, who := range []string{admin.email, "carol@example.com", "dave@example.com", admin.email} {
		if code, _ := x.do("POST", "/api/login", map[string]string{"email": who, "auth": wrong}, nil); code != http.StatusUnauthorized {
			t.Fatalf("guess %d: %d", i, code)
		}
	}
	bob.login() // the insider signs in to the own account from the same address
	if code, _ := x.do("POST", "/api/login", map[string]string{"email": admin.email, "auth": wrong}, nil); code != http.StatusUnauthorized {
		t.Fatalf("fifth guess: %d", code)
	}
	if code, _ := x.do("POST", "/api/prelogin", map[string]string{"email": admin.email}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("address not blocked after five guesses around a sign-in: %d", code)
	}
}

// A4: behind a trusted reverse proxy the client is the forwarded address.
func TestTrustedProxy(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin()
	n, _ := e.srv.Network(ctx)
	n.TrustedProxies = []string{"127.0.0.1"}
	if err := e.srv.SaveNetwork(ctx, n); err != nil {
		t.Fatal(err)
	}
	c := e.client()
	xff := func(v string) map[string]string { return map[string]string{"X-Forwarded-For": v} }
	// a client outside the allowed networks through the proxy is refused,
	// also with a private address written in front
	for _, v := range []string{"203.0.113.9", "10.1.1.1, 203.0.113.9"} {
		if code := c.doHdr("GET", "/login", xff(v), nil); code != http.StatusForbidden {
			t.Fatalf("outside client %q: %d", v, code)
		}
	}
	// the proxy's own address is no longer the server itself
	if code := c.doHdr("GET", "/login", nil, nil); code != http.StatusForbidden {
		t.Fatalf("proxy without a forwarded address: %d", code)
	}
	// a LAN client through the proxy: its failures block it, not the proxy
	wrong := map[string]string{"email": "admin@example.com", "auth": b64(vaultcrypto.Random(32))}
	for i := 0; i < 5; i++ {
		if code := c.doHdr("POST", "/api/login", xff("10.1.1.1"), wrong); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	pre := map[string]string{"email": "admin@example.com"}
	if code := c.doHdr("POST", "/api/prelogin", xff("10.1.1.1"), pre); code != http.StatusTooManyRequests {
		t.Fatalf("forwarded client not blocked: %d", code)
	}
	if code := c.doHdr("POST", "/api/prelogin", xff("10.1.1.2"), pre); code != http.StatusOK {
		t.Fatalf("another client behind the proxy: %d", code)
	}
	if until, _ := e.st.BlockedUntil(ctx, "10.1.1.1"); until.IsZero() {
		t.Fatal("no block of the forwarded address")
	}
	var n2 int
	_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE ip='10.1.1.1' AND action='login.failed'`).Scan(&n2)
	if n2 != 5 {
		t.Fatalf("audit entries of the forwarded address: %d", n2)
	}
	// a peer that is no proxy cannot name another address
	e.ip = "10.5.5.5"
	if code := c.doHdr("POST", "/api/prelogin", xff("10.1.1.2"), pre); code != http.StatusOK {
		t.Fatalf("untrusted peer: %d", code)
	}
	if code := c.doHdr("POST", "/api/prelogin", xff("127.0.0.1"), pre); code != http.StatusOK {
		t.Fatalf("untrusted peer claiming loopback: %d", code)
	}
	// the command-line reset forgets the proxies
	if err := ResetMgmtAllowList(ctx, e.st); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.srv.Network(ctx); len(n.TrustedProxies) != 0 {
		t.Fatalf("proxies after the reset: %v", n.TrustedProxies)
	}
	// IPv6 blocks cover the /64
	if guardKey("2001:db8:1:2:aaaa::1") != "2001:db8:1:2::/64" || guardKey("10.1.1.1") != "10.1.1.1" {
		t.Fatal("guard keys")
	}
}

// A4: saving the network settings refuses proxies that lock out the
// administrator who saves them.
func TestTrustedProxySaveGuard(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	vals := url.Values{"mgmt_listen": {":8443"}, "mgmt_allowed": {"10.0.0.0/8"}, "trusted_proxies": {"127.0.0.1"}}
	// the admin at 127.0.0.1 would become "a client behind the proxy" outside the list
	if code, _ := admin.form("/settings/network", vals); code != http.StatusBadRequest {
		t.Fatalf("lock-out accepted: %d", code)
	}
	vals.Set("trusted_proxies", "192.168.50.1")
	if code, _ := admin.form("/settings/network", vals); code != http.StatusSeeOther {
		t.Fatalf("save: %d", code)
	}
	if n, _ := e.srv.Network(context.Background()); len(n.TrustedProxies) != 1 || e.srv.MgmtACL.Proxies()[0].String() != "192.168.50.1/32" {
		t.Fatalf("saved %+v", n)
	}
}

// A5: single sign-on binds the provider's account; another account with
// the same address is refused until an administrator resets the link.
func TestSSOSubjectLink(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	idp := newFakeIdP(t)
	c := SSOSettings{Protocol: "oidc", Label: "Company", Issuer: idp.srv.URL, ClientID: "passzit", ClientSecret: e.st.SealSecret("settings.sso.client", "secret")}
	if err := e.st.SetSetting(ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	fresh := func() *client {
		x := e.client()
		x.email, x.pw, x.totp = bob.email, bob.pw, bob.totp
		return x
	}
	a, _ := fresh().authKey(bob.email, bob.pw)
	signIn := func(sub string) (string, string) {
		idp.mu.Lock()
		idp.email, idp.sub = "bob@example.com", sub
		idp.mu.Unlock()
		x := fresh()
		to := x.ssoSignIn(idp)
		var lr loginResp
		code, body := x.do("POST", "/api/login", map[string]string{"email": bob.email, "auth": a}, &lr)
		return to, fmt.Sprint(code, " ", lr.Next, " ", body)
	}
	if to, res := signIn("bob-1"); to != "/login?sso=bob%40example.com" || !strings.HasPrefix(res, "200 done") {
		t.Fatalf("first single sign-on: %q %s", to, res)
	}
	u, _ := e.st.UserByEmail(ctx, bob.email)
	if !u.SSOLinked {
		t.Fatal("not linked after the first sign-in")
	}
	// the same account again: fine; another one with bob's address: refused
	if to, res := signIn("bob-1"); to == "/login" || !strings.HasPrefix(res, "200 done") {
		t.Fatalf("same account: %q %s", to, res)
	}
	if to, res := signIn("mallory-7"); to != "/login" || strings.HasPrefix(res, "200 done") {
		t.Fatalf("another account of the provider: %q %s", to, res)
	}
	// a link that changes between the provider step and the password is caught too
	idp.mu.Lock()
	idp.sub = "bob-1"
	idp.mu.Unlock()
	x := fresh()
	x.ssoSignIn(idp)
	_ = e.st.ResetSSOLink(ctx, u.ID)
	_ = e.st.LinkSSO(ctx, u.ID, "oidc elsewhere someone")
	if code, _ := x.do("POST", "/api/login", map[string]string{"email": bob.email, "auth": a}, nil); code != http.StatusForbidden {
		t.Fatalf("changed link: %d", code)
	}
	// the administrator resets the link; the new account links
	if code, page := admin.get(fmt.Sprintf("/users/%d", u.ID)); code != http.StatusOK || !strings.Contains(page, "/reset-sso") {
		t.Fatalf("user page: %d", code)
	}
	if code, _ := admin.form(fmt.Sprintf("/users/%d/reset-sso", u.ID), nil); code != http.StatusSeeOther {
		t.Fatalf("reset: %d", code)
	}
	if to, res := signIn("mallory-7"); to == "/login" || !strings.HasPrefix(res, "200 done") {
		t.Fatalf("after the reset: %q %s", to, res)
	}
	if to, _ := signIn("bob-1"); to != "/login" {
		t.Fatal("old account accepted after relinking")
	}
}

// A6: enabling a disabled administrator again waits for a second one.
func TestFourEyesEnableAdmin(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.inviteAdmin(admin, "third@example.com", "Third-Master-Password-12")
	third, _ := e.st.UserByEmail(ctx, "third@example.com")
	if err := e.st.UpdateUser(ctx, third.ID, "", store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	p := DefaultPolicy
	p.KDF, p.FourEyes = fastKDF, true
	_ = e.st.SetSetting(ctx, settingPolicy, p)
	if code, _ := admin.form(fmt.Sprintf("/users/%d", third.ID), url.Values{"display_name": {""}, "role": {"admin"}, "disabled": {""}}); code != http.StatusSeeOther {
		t.Fatalf("held enable: %d", code)
	}
	if u, _ := e.st.UserByID(ctx, third.ID); !u.Disabled {
		t.Fatal("administrator enabled without approval")
	}
	list, _ := e.st.Approvals(ctx)
	if len(list) != 1 || list[0].Action != "user.enable-admin" {
		t.Fatalf("approvals %+v", list)
	}
	second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	if u, _ := e.st.UserByID(ctx, third.ID); u.Disabled {
		t.Fatal("not enabled after the approval")
	}
}

// A7: new recovery codes are refused while the account is throttled.
func TestAccountCodesThrottled(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	for i := 0; i < 4*DefaultSecurity.MaxAttempts; i++ {
		e.srv.guard.fail(ctx, "127.0.0.1", admin.email, "test")
	}
	before, _ := e.st.GetTwoFactor(ctx, 1)
	if code, _ := admin.form("/account/codes", url.Values{"code": {admin.code()}}); code != http.StatusTooManyRequests {
		t.Fatalf("throttled account: %d", code)
	}
	if after, _ := e.st.GetTwoFactor(ctx, 1); fmt.Sprint(after.Codes) != fmt.Sprint(before.Codes) {
		t.Fatal("codes replaced while throttled")
	}
	e.srv.guard.success(admin.email)
	if code, _ := admin.form("/account/codes", url.Values{"code": {admin.code()}}); code != http.StatusOK {
		t.Fatalf("new codes: %d", code)
	}
	if after, _ := e.st.GetTwoFactor(ctx, 1); fmt.Sprint(after.Codes) == fmt.Sprint(before.Codes) {
		t.Fatal("codes not replaced")
	}
}

// A8: saving the own profile changes only the name.
func TestProfileKeepsRoleAndState(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	u, _ := e.st.UserByEmail(ctx, "bob@example.com")
	stale := *u // read at the start of bob's request
	if err := e.st.UpdateUser(ctx, u.ID, "", store.RoleUser, true); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/account/profile", strings.NewReader("display_name=Bobby"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), ctxUser, &stale))
	e.srv.handleAccountProfile(httptest.NewRecorder(), req)
	after, _ := e.st.UserByID(ctx, u.ID)
	if !after.Disabled || after.DisplayName != "Bobby" {
		t.Fatalf("after the profile save: disabled %v, name %q", after.Disabled, after.DisplayName)
	}
}

// A9: the guard fails closed and stays bounded; IPv6 counts per /64.
func TestGuardLimits(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	g := e.srv.guard
	for i := 0; i < DefaultSecurity.MaxAttempts; i++ {
		g.fail(ctx, fmt.Sprintf("2001:db8:7:8::%x", i+1), "", "test")
	}
	if g.blocked(ctx, "2001:db8:7:8:ffff::1").IsZero() {
		t.Fatal("guesses from one /64 not counted together")
	}
	if !g.blocked(ctx, "2001:db8:7:9::1").IsZero() {
		t.Fatal("another /64 blocked")
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if g.blocked(gone, "10.2.2.2").IsZero() {
		t.Fatal("a failed block check lets the sign-in through")
	}
	old := e.clock.Add(-24 * time.Hour)
	g.mu.Lock()
	for i := 0; i < maxTracked; i++ {
		g.ips[fmt.Sprint("x", i)] = []time.Time{old}
	}
	g.mu.Unlock()
	g.fail(ctx, "10.3.3.3", "", "test")
	g.mu.Lock()
	n := len(g.ips)
	g.mu.Unlock()
	if n >= maxTracked {
		t.Fatalf("%d addresses kept", n)
	}
}

// Unknown addresses answer with key-derivation settings real accounts use.
func TestPreloginUnknownKDF(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	// the admin's account keeps an older setting after a policy change
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET kdf='{"alg":"argon2id","m":65536,"t":3,"p":4}'`); err != nil {
		t.Fatal(err)
	}
	var own preloginResp
	admin.must("POST", "/api/prelogin", map[string]string{"email": admin.email}, &own)
	seen := map[vaultcrypto.KDF]int{}
	for i := 0; i < 40; i++ {
		var a, b preloginResp
		addr := fmt.Sprintf("ghost%d@example.com", i)
		admin.must("POST", "/api/prelogin", map[string]string{"email": addr}, &a)
		admin.must("POST", "/api/prelogin", map[string]string{"email": addr}, &b)
		if a.KDF != b.KDF {
			t.Fatal("the answer for one address changes")
		}
		seen[a.KDF]++
	}
	if seen[own.KDF] == 0 || seen[fastKDF] == 0 || len(seen) != 2 {
		t.Fatalf("settings for unknown addresses: %v (account %v)", seen, own.KDF)
	}
}
