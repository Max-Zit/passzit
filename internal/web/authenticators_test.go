package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
	"github.com/max-zit/passzit/internal/webauthn"
	"github.com/max-zit/passzit/internal/webauthn/webauthntest"
)

// otherCode is a fresh code of another app of the account.
func (c *client) otherCode(secret string) string {
	c.e.t.Helper()
	c.e.tick()
	code, err := auth.TOTPCode(secret, c.e.clock.Unix()/30)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return code
}

func (c *client) proof(code string) factorReq {
	c.e.t.Helper()
	cur, _ := c.authKey(c.email, c.pw)
	return factorReq{CurrentAuth: cur, Code: code}
}

// addApp adds a further authenticator app and returns its secret.
func (c *client) addApp(name string) string {
	c.e.t.Helper()
	var en enrollResp
	c.must("POST", "/api/account/apps/start", c.proof(c.code()), &en)
	c.must("POST", "/api/account/apps", appFinishReq{Name: name, Code: c.otherCode(en.Secret)}, nil)
	return en.Secret
}

func (c *client) apps() []store.Authenticator {
	c.e.t.Helper()
	u, err := c.e.st.UserByEmail(context.Background(), c.email)
	if err != nil {
		c.e.t.Fatal(err)
	}
	tf, err := c.e.st.GetTwoFactor(context.Background(), u.ID)
	if err != nil {
		c.e.t.Fatal(err)
	}
	return tf.Apps
}

// signInCode signs in with a given code and returns the status.
func (c *client) signInCode(code string) int {
	c.e.t.Helper()
	x := c.e.client()
	a, _ := x.authKey(c.email, c.pw)
	x.must("POST", "/api/login", loginReq{Email: c.email, Auth: a}, nil)
	st, _ := x.do("POST", "/api/login/2fa", codeReq{Code: code}, nil)
	return st
}

func TestSeveralAuthenticators(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	phone, tablet := admin.totp, admin.addApp("  Tablet <b>at home</b> ")
	if phone == tablet || len(admin.apps()) != 2 {
		t.Fatalf("apps: %d", len(admin.apps()))
	}
	for _, s := range []string{phone, tablet} {
		if st := admin.signInCode(admin.otherCode(s)); st != http.StatusOK {
			t.Fatalf("sign-in: %d", st)
		}
	}
	// each code works once, and the replay guard of one app is not that of
	// the other: both codes of the same moment are good
	a, b := admin.otherCode(phone), ""
	b, _ = auth.TOTPCode(tablet, e.clock.Unix()/30)
	for i, w := range []struct {
		code string
		want int
	}{{a, http.StatusOK}, {b, http.StatusOK}, {a, http.StatusUnauthorized}, {b, http.StatusUnauthorized}} {
		if st := admin.signInCode(w.code); st != w.want {
			t.Fatalf("sign-in %d: %d, want %d", i, st, w.want)
		}
	}
	code, page := admin.get("/account")
	if code != http.StatusOK || !strings.Contains(page, "Tablet &lt;b&gt;at home&lt;/b&gt;") || strings.Contains(page, "<b>at home") {
		t.Fatalf("account page: %d", code)
	}
	if strings.Contains(page, phone) || strings.Contains(page, tablet) {
		t.Fatal("a secret is on the account page")
	}
	// the log says which app was used, and never the secret
	_, log := admin.get("/audit")
	if !strings.Contains(log, "2fa.app.add") || !strings.Contains(log, "Tablet") || strings.Contains(log, tablet) {
		t.Fatal("audit log of the new app")
	}

	// the lost phone goes, with a code of the tablet
	apps := admin.apps()
	admin.must("POST", fmt.Sprintf("/api/account/apps/%d/remove", apps[0].ID), admin.proof(admin.otherCode(tablet)), nil)
	if st := admin.signInCode(admin.otherCode(phone)); st != http.StatusUnauthorized {
		t.Fatalf("the removed app still signs in: %d", st)
	}
	if st := admin.signInCode(admin.otherCode(tablet)); st != http.StatusOK {
		t.Fatalf("the other app: %d", st)
	}
	// the only one stays, and that is said before a recovery code is used up
	admin.totp = tablet
	codes := func() int {
		u, _ := e.st.UserByEmail(context.Background(), admin.email)
		tf, _ := e.st.GetTwoFactor(context.Background(), u.ID)
		return len(tf.Codes)
	}
	before := codes()
	if st, _ := admin.do("POST", fmt.Sprintf("/api/account/apps/%d/remove", apps[1].ID), admin.proof(admin.code()), nil); st != http.StatusConflict || len(admin.apps()) != 1 || codes() != before {
		t.Fatalf("the last app: %d", st)
	}
	// the store refuses it as well (two requests at once)
	u, _ := e.st.UserByEmail(context.Background(), admin.email)
	if _, err := e.st.RemoveAuthenticator(context.Background(), u.ID, "", apps[1].ID); err != store.ErrLastAuthenticator || len(admin.apps()) != 1 {
		t.Fatalf("the last app in the store: %v", err)
	}
}

// Neither an open session nor the password alone changes the second factor.
func TestAuthenticatorNeedsProof(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	second := bob.addApp("Second")
	id := bob.apps()[0].ID
	good := bob.proof("")
	for name, q := range map[string]func() factorReq{
		"nothing":       func() factorReq { return factorReq{} },
		"password only": func() factorReq { return good },
		"code only":     func() factorReq { return factorReq{Code: bob.code()} },
		"wrong password": func() factorReq {
			x, _ := bob.authKey(bob.email, "wrong-password-123")
			return factorReq{CurrentAuth: x, Code: bob.code()}
		},
		"wrong code":              func() factorReq { return factorReq{CurrentAuth: good.CurrentAuth, Code: "000000"} },
		"code of another account": func() factorReq { return factorReq{CurrentAuth: good.CurrentAuth, Code: admin.code()} },
		"a key without a challenge": func() factorReq {
			return factorReq{CurrentAuth: good.CurrentAuth, Key: &webauthn.Assertion{ID: "x"}}
		},
	} {
		for _, path := range []string{"/api/account/apps/start", fmt.Sprintf("/api/account/apps/%d/remove", id)} {
			e.clock = e.clock.Add(time.Hour) // (the limits of an earlier wrong try)
			bob.login()
			if st, _ := bob.do("POST", path, q(), nil); st != http.StatusForbidden {
				t.Errorf("%s with %s: %d", path, name, st)
			}
		}
	}
	if len(bob.apps()) != 2 {
		t.Fatalf("%d apps", len(bob.apps()))
	}
	e.clock = e.clock.Add(time.Hour)
	bob.login()
	// a used code does not count twice
	code := bob.code()
	bob.must("POST", "/api/account/apps/start", bob.proof(code), nil)
	if st, _ := bob.do("POST", "/api/account/apps/start", bob.proof(code), nil); st != http.StatusForbidden {
		t.Fatalf("the same code again: %d", st)
	}
	// without a start, or with another session, there is nothing to finish
	x := e.client()
	x.email, x.pw, x.totp = bob.email, bob.pw, second
	x.login()
	if st, _ := x.do("POST", "/api/account/apps", appFinishReq{Code: x.code()}, nil); st != http.StatusConflict {
		t.Fatalf("finish in another session: %d", st)
	}
	// too late
	var en enrollResp
	bob.must("POST", "/api/account/apps/start", bob.proof(bob.code()), &en)
	e.clock = e.clock.Add(pendingAppLife + time.Minute)
	if st, _ := bob.do("POST", "/api/account/apps", appFinishReq{Code: bob.otherCode(en.Secret)}, nil); st != http.StatusConflict {
		t.Fatalf("finish too late: %d", st)
	}
	admin.login()
	// somebody else's app is not there
	if st, _ := admin.do("POST", fmt.Sprintf("/api/account/apps/%d/remove", id), admin.proof(admin.code()), nil); st != http.StatusNotFound {
		t.Fatalf("the app of another user: %d", st)
	}
	if st, _ := admin.form(fmt.Sprintf("/account/apps/%d/rename", id), url.Values{"name": {"Mine"}}); st != http.StatusSeeOther || bob.apps()[0].Name != "" {
		t.Fatalf("rename the app of another user: %d", st)
	}
	bob.form(fmt.Sprintf("/account/apps/%d/rename", id), url.Values{"name": {" Phone "}})
	if n := bob.apps()[0].Name; n != "Phone" {
		t.Fatalf("name %q", n)
	}
}

// Recovery codes and security keys prove an existing factor too; a code of
// the sign-in is not one of the confirmation.
func TestAuthenticatorProofs(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	_, page := admin.form("/account/codes", url.Values{"code": {admin.code()}})
	rec := regexp.MustCompile(`\b[A-Z2-7]{4}-[A-Z2-7]{4}\b`).FindString(page)
	if rec == "" {
		t.Fatal("no recovery code on the page")
	}
	admin.must("POST", "/api/account/apps/start", admin.proof(rec), nil)
	if st, _ := admin.do("POST", "/api/account/apps/start", admin.proof(rec), nil); st != http.StatusForbidden {
		t.Fatalf("the recovery code twice: %d", st)
	}
	cur, _ := admin.authKey(admin.email, admin.pw)
	key := webauthntest.New(webauthn.AlgES256)
	var o createOptions
	admin.must("POST", "/api/account/keys/start", admin.proof(admin.code()), &o)
	admin.must("POST", "/api/account/keys", keyRegisterReq{Name: "YubiKey", Reg: key.Register(o.RPID, e.ts.URL, o.Challenge), CurrentAuth: cur}, nil)
	var g getOptions
	admin.must("POST", "/api/account/apps/key", nil, &g)
	as := key.SignIn(g.RPID, e.ts.URL, g.Challenge)
	var en enrollResp
	admin.must("POST", "/api/account/apps/start", factorReq{CurrentAuth: cur, Key: &as}, &en)
	if st, _ := admin.do("POST", "/api/account/apps/start", factorReq{CurrentAuth: cur, Key: &as}, nil); st != http.StatusForbidden {
		t.Fatalf("the answer of the key twice: %d", st)
	}
	admin.must("POST", "/api/account/apps", appFinishReq{Code: admin.otherCode(en.Secret)}, nil)
	if len(admin.apps()) != 2 {
		t.Fatalf("%d apps", len(admin.apps()))
	}
}

func TestAuthenticatorLimitAndReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	for i := len(bob.apps()); i < store.MaxAuthenticators; i++ {
		bob.addApp(fmt.Sprint("App ", i))
	}
	if st, _ := bob.do("POST", "/api/account/apps/start", bob.proof(bob.code()), nil); st != http.StatusConflict {
		t.Fatalf("one too many: %d", st)
	}
	u, _ := e.st.UserByEmail(ctx, bob.email)
	if err := e.st.AddAuthenticator(ctx, u.ID, "", "x", "JBSWY3DPEHPK3PXP", 0); err != store.ErrConflict {
		t.Fatalf("one too many in the store: %v", err)
	}
	last := bob.apps()[4].Secret
	admin.form(fmt.Sprintf("/users/%d/reset-2fa", u.ID), nil)
	if n := len(bob.apps()); n != 0 {
		t.Fatalf("%d apps after the reset", n)
	}
	// nothing is added to an account without a second factor: it would go
	// around the set-up at the sign-in
	if err := e.st.AddAuthenticator(ctx, u.ID, "", "x", last, 0); err != store.ErrNotFound {
		t.Fatalf("added after the reset: %v", err)
	}
	c := e.client()
	c.email, c.pw = bob.email, bob.pw
	a, _ := c.authKey(c.email, c.pw)
	var lr loginResp
	c.must("POST", "/api/login", loginReq{Email: c.email, Auth: a}, &lr)
	if lr.Next != "enroll" {
		t.Fatalf("after the reset: %+v", lr)
	}
	c.enroll()
	if n := len(c.apps()); n != 1 {
		t.Fatalf("%d apps after the new set-up", n)
	}
	if st := c.signInCode(c.otherCode(last)); st != http.StatusUnauthorized {
		t.Fatalf("an app from before the reset: %d", st)
	}
}

// One pending app gives one app, also with two requests at once, and one code
// is accepted once.
func TestAuthenticatorRaces(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	var en enrollResp
	admin.must("POST", "/api/account/apps/start", admin.proof(admin.code()), &en)
	code := admin.otherCode(en.Secret)
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = admin.do("POST", "/api/account/apps", appFinishReq{Name: "Twice", Code: code}, nil)
		}()
	}
	wg.Wait()
	if n := len(admin.apps()); n != 2 {
		t.Fatalf("%d apps", n)
	}
	// both apps removed at the same moment: one stays
	u, _ := e.st.UserByEmail(context.Background(), admin.email)
	for _, a := range admin.apps() {
		wg.Add(1)
		go func(id int64) {
			defer wg.Done()
			_, _ = e.st.RemoveAuthenticator(context.Background(), u.ID, "", id)
		}(a.ID)
	}
	wg.Wait()
	if n := len(admin.apps()); n != 1 {
		t.Fatalf("%d apps after removing both", n)
	}
}

// A started recovery ends when the second factor changes meanwhile.
func TestRecoveryStateSeesApps(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	ctx := context.Background()
	u, _ := e.st.UserByEmail(ctx, admin.email)
	rec := b64(vaultcrypto.Random(32))
	cur, _ := admin.authKey(admin.email, admin.pw)
	checked, _, _ := e.st.VerifyAuth(ctx, u.ID, cur)
	if err := e.st.SetRecovery(ctx, u.ID, rec, b64(append([]byte{vaultcrypto.Version}, vaultcrypto.Random(60)...)), "", checked); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		_, s, err := e.st.CheckRecovery(ctx, admin.email, rec)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a := state()
	admin.addApp("Second")
	b := state()
	admin.must("POST", fmt.Sprintf("/api/account/apps/%d/remove", admin.apps()[1].ID), admin.proof(admin.code()), nil)
	if a == b || state() != a {
		t.Fatal("the state does not follow the apps")
	}
}

// pending is a sign-in after the master password.
func (c *client) pending() *client {
	c.e.t.Helper()
	x := c.e.client()
	a, _ := x.authKey(c.email, c.pw)
	x.must("POST", "/api/login", loginReq{Email: c.email, Auth: a}, nil)
	return x
}

// Many guesses at once get no more tries than the limits allow.
func TestCodeGuessesAtOnce(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	var waiting []*client
	for i := 0; i < 8; i++ {
		waiting = append(waiting, admin.pending())
	}
	e.ip = "10.9.9.9"
	var wg sync.WaitGroup
	var mu sync.Mutex
	looked := 0
	for _, c := range waiting {
		for i := 0; i < 4; i++ {
			wg.Add(1)
			go func(c *client) {
				defer wg.Done()
				if st, _ := c.do("POST", "/api/login/2fa", codeReq{Code: "000000"}, nil); st == http.StatusUnauthorized {
					mu.Lock()
					looked++
					mu.Unlock()
				}
			}(c)
		}
	}
	wg.Wait()
	// (requests after the block meet a sign-in that has ended: 401 too, but
	// without a look at the code; the log has the ones that were compared)
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM audit_log WHERE action='login.failed' AND detail LIKE 'wrong second-factor%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n > DefaultSecurity.MaxAttempts {
		t.Fatalf("%d codes were compared, %d allowed (%d answers)", n, DefaultSecurity.MaxAttempts, looked)
	}
}

// A code used twice is a slip, not a guess; a phone with a wrong clock does
// not block the address either.
func TestCodeSlipsDoNotBlock(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	e.ip = "10.9.9.9"
	code := admin.code()
	if st := admin.signInCode(code); st != http.StatusOK {
		t.Fatalf("sign-in: %d", st)
	}
	for i := 0; i < 2*DefaultSecurity.MaxAttempts; i++ {
		if st := admin.signInCode(code); st != http.StatusUnauthorized {
			t.Fatalf("the same code again: %d", st)
		}
	}
	var en enrollResp
	admin.must("POST", "/api/account/apps/start", admin.proof(admin.code()), &en)
	for i := 0; i < 9; i++ {
		if st, _ := admin.do("POST", "/api/account/apps", appFinishReq{Code: "000000"}, nil); st != http.StatusBadRequest {
			t.Fatalf("wrong code of the new app %d: %d", i, st)
		}
	}
	admin.must("POST", "/api/account/apps", appFinishReq{Code: admin.otherCode(en.Secret)}, nil)
	admin.must("POST", "/api/account/apps/start", admin.proof(admin.code()), &en)
	for i := 0; i < 10; i++ {
		_, _ = admin.do("POST", "/api/account/apps", appFinishReq{Code: "000000"}, nil)
	}
	if st, _ := admin.do("POST", "/api/account/apps", appFinishReq{Code: admin.otherCode(en.Secret)}, nil); st != http.StatusConflict {
		t.Fatalf("after ten wrong codes: %d", st)
	}
}

// After many wrong codes in a day the apps are closed, whatever the address;
// recovery codes work on, and a new master password opens the apps again.
func TestWrongCodesInADay(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	_, page := admin.form("/account/codes", url.Values{"code": {admin.code()}})
	rec := regexp.MustCompile(`\b[A-Z2-7]{4}-[A-Z2-7]{4}\b`).FindString(page)
	for i := 0; i < maxWrongCodes; i++ {
		e.clock = e.clock.Add(20 * time.Minute) // (under the limits of a quarter of an hour)
		e.ip = fmt.Sprintf("10.9.%d.9", i)
		if st := admin.signInCode("000000"); st != http.StatusUnauthorized {
			t.Fatalf("wrong code %d: %d", i, st)
		}
	}
	if st := admin.signInCode(admin.code()); st != http.StatusUnauthorized {
		t.Fatalf("a right code after %d wrong ones: %d", maxWrongCodes, st)
	}
	if st := admin.signInCode(rec); st != http.StatusOK {
		t.Fatalf("a recovery code: %d", st)
	}
	e.srv.guard.forgetCodes(admin.email)
	if st := admin.signInCode(admin.code()); st != http.StatusOK {
		t.Fatalf("after a new master password: %d", st)
	}
}

// A request of a session that ended meanwhile adds and removes nothing.
func TestFactorsNeedLiveSession(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	admin.addApp("Second")
	id, gone := admin.apps()[1].ID, strings.Repeat("ab", 32)
	if err := e.st.AddAuthenticator(ctx, 1, gone, "x", "JBSWY3DPEHPK3PXP", 0); err != store.ErrNotFound {
		t.Errorf("add an app: %v", err)
	}
	if _, err := e.st.RemoveAuthenticator(ctx, 1, gone, id); err != store.ErrNotFound {
		t.Errorf("remove an app: %v", err)
	}
	if err := e.st.AddSecurityKey(ctx, 1, gone, store.SecurityKey{ID: "k", PublicKey: []byte{1}, Alg: -7}); err != store.ErrNotFound {
		t.Errorf("add a key: %v", err)
	}
	keys, _ := e.st.SecurityKeys(ctx, 1)
	if len(admin.apps()) != 2 || len(keys) != 0 {
		t.Fatal("something changed")
	}
}

func TestFactorName(t *testing.T) {
	if n := store.FactorName("  " + strings.Repeat("Ш", 80) + " "); n != strings.Repeat("Ш", 60) {
		t.Fatalf("%d characters", len([]rune(n)))
	}
}

// The owner hears of wrong codes once a day while they go on, and when the
// apps are closed.
func TestWrongCodeWarnings(t *testing.T) {
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	g := newLoginGuard(nil, func() time.Time { return now })
	warned := map[int]bool{}
	for i := 1; i <= maxWrongCodes+3; i++ {
		now = now.Add(time.Minute)
		if _, w := g.wrongCode("A@example.com"); w {
			warned[i] = true
		}
	}
	if len(warned) != 2 || !warned[warnWrongCodes] || !warned[maxWrongCodes] || !g.codesOver("a@example.com") {
		t.Fatalf("warned at %v", warned)
	}
	now = now.Add(25 * time.Hour)
	if g.codesOver("a@example.com") {
		t.Fatal("still closed a day later")
	}
	n := 0
	for i := 0; i < 60; i++ { // one every two hours, for five days
		now = now.Add(2 * time.Hour)
		if _, w := g.wrongCode("a@example.com"); w {
			n++
		}
	}
	if n < 4 || n > 6 {
		t.Fatalf("%d mails in five days", n)
	}
}

// Without an app a key is of no use; one that is there anyway does not
// become a way in with the first app.
func TestKeysNeedAnApp(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	for i := 0; i < store.MaxSecurityKeys; i++ {
		if err := e.st.AddSecurityKey(ctx, 1, "", store.SecurityKey{ID: fmt.Sprint("k", i), PublicKey: []byte{1}, Alg: -7}); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := admin.do("POST", "/api/account/keys/start", admin.proof(admin.code()), nil); st != http.StatusConflict {
		t.Fatalf("one key too many: %d", st)
	}
	u, _ := e.st.UserByEmail(ctx, bob.email)
	if err := e.st.ResetTwoFactor(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.st.AddSecurityKey(ctx, u.ID, "", store.SecurityKey{ID: "planted", PublicKey: []byte{1}, Alg: -7}); err != nil {
		t.Fatal(err)
	}
	e.srv.DevNo2FA = true
	c := e.client()
	c.email, c.pw = bob.email, bob.pw
	c.login()
	cur, _ := c.authKey(c.email, c.pw)
	if st, _ := c.do("POST", "/api/account/keys/start", factorReq{CurrentAuth: cur}, nil); st != http.StatusConflict {
		t.Fatalf("a key without an app: %d", st)
	}
	_, wait, err := e.st.CreateSession(ctx, u.ID, store.StageMFA, time.Minute, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, u.ID, wait.Hash, "JBSWY3DPEHPK3PXP", 1, []string{}); err != nil {
		t.Fatal(err)
	}
	if keys, _ := e.st.SecurityKeys(ctx, u.ID); len(keys) != 0 {
		t.Fatal("the planted key is a second factor now")
	}
}
