package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// waitLocks waits until n database sessions of this test wait for a lock.
func waitLocks(t *testing.T, e *env, n int) {
	t.Helper()
	for range 400 {
		var k int
		_ = e.st.Pool().QueryRow(t.Context(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&k)
		if k >= n {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("nobody waits")
}

// D1: an administrator whose role is being taken away cannot write it back
// with a request that is under way at the same time.
func TestDemotionCannotBeUndone(t *testing.T) {
	for _, how := range []string{"demote", "disable"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			ctx := t.Context()
			admin := e.setupAdmin()
			eve := e.inviteAdmin(admin, "eve@example.com", "Eve-Master-Password-123")
			third := e.inviteAdmin(admin, "third@example.com", "Third-Master-Password-1")
			e.fourEyes()
			u, _ := e.st.UserByEmail(ctx, "eve@example.com")
			p := fmt.Sprintf("/users/%d", u.ID)
			v := url.Values{"role": {"user"}, "display_name": {"Eve"}}
			if how == "disable" {
				v = url.Values{"role": {"admin"}, "disabled": {"1"}, "display_name": {"Eve"}}
			}
			admin.form(p, v)
			ap := lastApproval(t, e)
			tx, err := e.st.Pool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(8821337911)`); err != nil {
				t.Fatal(err)
			}
			approved, own := make(chan int, 1), make(chan int, 1)
			go func() { c, _ := third.form(fmt.Sprintf("/approvals/%d/approve", ap.ID), nil); approved <- c }()
			waitLocks(t, e, 1)
			go func() { c, _ := eve.form(p, url.Values{"role": {"admin"}, "display_name": {"Eve"}}); own <- c }()
			time.Sleep(300 * time.Millisecond) // hers is on the server now
			_ = tx.Rollback(ctx)
			<-approved
			if code := <-own; code == http.StatusSeeOther {
				t.Errorf("her request was carried out: %d", code)
			}
			after, _ := e.st.UserByEmail(ctx, "eve@example.com")
			if after.IsAdmin() && !after.Disabled {
				t.Fatalf("still an active administrator (approval %+v)", lastApproval(t, e))
			}
		})
	}
}

// D3: many changes at once run one after the other, also while others wait
// for an answer; the last state is one of them, not a mixture.
func TestAdminChangesTakeTurns(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	// the turn is taken: a change waits, a page and a long action do not
	e.srv.adminTurn <- struct{}{}
	done := make(chan int, 1)
	go func() { c, _ := admin.form("/settings/policy", policyForm(url.Values{"four_eyes": {"1"}})); done <- c }()
	time.Sleep(200 * time.Millisecond)
	if code, _ := second.get("/settings/policy"); code != http.StatusOK {
		t.Fatalf("a page: %d", code)
	}
	if code, _ := second.form("/settings/version/check", nil); code != http.StatusSeeOther {
		t.Fatalf("a long action: %d", code)
	}
	select {
	case c := <-done:
		t.Fatalf("did not wait: %d", c)
	default:
	}
	<-e.srv.adminTurn
	if c := <-done; c != http.StatusSeeOther || !e.srv.policy(t.Context()).FourEyes {
		t.Fatalf("after the wait: %d", c)
	}
	// with four-eyes on, nothing under way may switch it off
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { second.form("/settings/policy", policyForm(nil)) })
	}
	wg.Wait()
	if !e.srv.policy(t.Context()).FourEyes {
		t.Fatal("switched off without an approval")
	}
}

// The rules of the server cannot be read: a sensitive action waits for the
// second administrator, and sign-ins of the company are not waved through.
func TestUnreadableSettingsRefuse(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	b, _ := e.st.UserByEmail(ctx, bob.email)
	a, _ := e.st.UserByEmail(ctx, admin.email)
	req := httptest.NewRequest(http.MethodPost, "/api/login", nil)
	if msg := e.srv.directoryCheck(req, b, true); msg != "" {
		t.Fatal(msg)
	}
	for _, key := range []string{settingSSO, settingLDAP} {
		if _, err := e.st.Pool().Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, '"broken"') ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, key); err != nil {
			t.Fatal(err)
		}
		if e.srv.directoryCheck(req, b, true) == "" {
			t.Fatalf("%s cannot be read, and the user may in", key)
		}
		if msg := e.srv.directoryCheck(req, a, true); msg != "" {
			t.Fatalf("%s: the administrator is locked out: %s", key, msg)
		}
		if _, err := e.st.Pool().Exec(ctx, `DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatal(err)
		}
	}
	if e.srv.needsApproval(req) {
		t.Fatal("four-eyes is off")
	}
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, '"broken"') ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value`, settingPolicy); err != nil {
		t.Fatal(err)
	}
	if !e.srv.needsApproval(req) {
		t.Fatal("the policy cannot be read, and nobody is asked")
	}
}

// D2: finishing the access through a group leaves a membership alone that
// somebody gave directly meanwhile.
func TestGroupAccessOverDirectMember(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, vkey := newUUID(), vaultcrypto.Random(32)
	name, _ := vaultcrypto.Seal(vkey, []byte("Team"), vaultcrypto.AADVaultName(vid))
	self, _ := vaultcrypto.SealTo(admin.keys.public, vkey, vaultcrypto.AADVaultKey(vid))
	admin.must("POST", "/api/vaults", createVaultReq{ID: vid, Data: name, WrappedKey: self}, nil)
	bobID, bobPub := admin.directoryKey("bob@example.com")
	wk, _ := vaultcrypto.SealTo(bobPub, vkey, vaultcrypto.AADVaultKey(vid))
	gid, err := e.st.SaveGroup(ctx, 0, "ops", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bobID}); err != nil {
		t.Fatal(err)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil)
	end := e.clock.Add(24 * time.Hour)
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, WrappedKey: wk, Rights: "view", ExpiresAt: &end}, nil)
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, WrappedKey: wk, Rights: "manage", GroupID: &gid}, nil)
	m, err := e.st.VaultMembers(ctx, bobID, vid)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range m {
		if x.UserID == bobID && (x.Rights != "view" || x.ExpiresAt == nil || x.GroupID != nil) {
			t.Fatalf("changed: %+v", x)
		}
	}
	// without a direct membership it works as before, and ends with the group
	if err := e.st.RemoveMember(ctx, 1, vid, bobID); err != nil {
		t.Fatal(err)
	}
	var v int
	_ = e.st.Pool().QueryRow(ctx, `SELECT key_version FROM vaults WHERE id=$1`, vid).Scan(&v)
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, WrappedKey: wk, Rights: "manage", GroupID: &gid, KeyVersion: &v}, nil)
	if err := e.st.SetGroupMembers(ctx, gid, []int64{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.VaultMembers(ctx, bobID, vid); err == nil {
		t.Fatal("still a member without the group")
	}
}

// D4, D5: what writes to the audit log has a limit; a search text cut inside
// a character is no error.
func TestOwnActionsAreLimited(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(t.Context(), admin.email)
	for range maxOwnActions - 1 {
		e.srv.ownActions.allow(u.ID, e.clock, maxOwnActions)
	}
	id := newUUID()
	key := vaultcrypto.Random(32)
	name, _ := vaultcrypto.Seal(key, []byte("Team"), vaultcrypto.AADVaultName(id))
	self, _ := vaultcrypto.SealTo(admin.keys.public, key, vaultcrypto.AADVaultKey(id))
	admin.must("POST", "/api/vaults", createVaultReq{ID: id, Data: name, WrappedKey: self}, nil)
	for _, x := range [][2]string{{"PUT", "/api/vaults/" + id}, {"DELETE", "/api/vaults/" + id}, {"POST", "/api/vaults"}, {"POST", "/api/sends"}, {"DELETE", "/api/sends/" + id}} {
		if code, _ := admin.do(x[0], x[1], map[string]string{}, nil); code != http.StatusTooManyRequests {
			t.Errorf("%s %s over the limit: %d", x[0], x[1], code)
		}
	}
	e.clock = e.clock.Add(time.Hour)
	admin.login()
	admin.must("DELETE", "/api/vaults/"+id, nil, nil)
	if code, _ := admin.get("/audit?q=" + url.QueryEscape("a"+strings.Repeat("ž", 150))); code != http.StatusOK {
		t.Fatalf("long search: %d", code)
	}
}

// AU1: only one encrypted assertion is ever decrypted, and only of an answer
// of a sensible size.
func TestSAMLManyAssertions(t *testing.T) {
	one := `<saml:EncryptedAssertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"><EncryptedData/></saml:EncryptedAssertion>`
	if err := checkSAMLResponse([]byte("<r>"+one+one+"</r>"), nil); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("two: %v", err)
	}
	if err := checkSAMLResponse([]byte("<r>"+strings.Repeat(" ", maxSAMLResponse)+"</r>"), nil); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("large: %v", err)
	}
}

// AU2: an invitation is no way around the identity provider.
func TestInvitationNeedsSSO(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	if err := e.st.SetSetting(ctx, settingSSO, SSOSettings{Protocol: "oidc", Label: "Company", Issuer: "https://idp.example", ClientID: "x", Required: true}); err != nil {
		t.Fatal(err)
	}
	join := func(role string) (*client, loginResp) {
		_, page := admin.form("/users/invite", url.Values{"email": {"new-" + role + "@example.com"}, "role": {role}})
		i := strings.Index(page, "/invite/")
		if i < 0 {
			t.Fatal("no invitation")
		}
		tok := page[i+8:]
		c := e.client()
		body := c.newAccount("new-"+role+"@example.com", "Some-Master-Password-22")
		body["invite"] = tok[:strings.IndexAny(tok, "<\"")]
		var lr loginResp
		c.must("POST", "/api/invite", body, &lr)
		return c, lr
	}
	c, lr := join("user")
	if lr.Next != "login" {
		t.Fatalf("next: %+v", lr)
	}
	for _, p := range []string{"/api/sync", "/api/login/enroll"} {
		if code, _ := c.get(p); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if _, page := c.get("/login"); !strings.Contains(page, "Your account is created. Sign in with Company first.") {
		t.Fatal("the page does not say what to do")
	}
	if _, lr := join("admin"); lr.Next != "enroll" {
		t.Fatalf("an administrator: %+v", lr)
	}
}

// AU3: who came through the identity provider before, also without a lasting
// name, does not add an authenticator app with the master password alone.
func TestEnrollAfterTransientSSO(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	c := SSOSettings{Protocol: "saml", Label: "Company"}
	u, _ := e.st.UserByEmail(ctx, "bob@example.com")
	req := func() *http.Request { return httptest.NewRequest(http.MethodGet, "/api/login/enroll", nil) }
	if err := e.st.SetSetting(ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	if !e.srv.mayEnroll(httptest.NewRecorder(), req(), u) {
		t.Fatal("never used single sign-on")
	}
	w := httptest.NewRecorder()
	e.srv.ssoDone(w, req(), c, u.Email, "", nil, false)
	confirmed := confirmedRequest(w)
	x := &store.Session{UserID: u.ID, Proof: u.Proof}
	if u.Proof == "" { // (as after a checked master password)
		_, s, err := e.st.CreateSession(ctx, u.ID, store.StageMFA, time.Minute, "", "")
		if err != nil {
			t.Fatal(err)
		}
		x = s
	}
	if !e.srv.finishLogin(httptest.NewRecorder(), confirmed, x, u, "test") {
		t.Fatal("sign-in")
	}
	u, _ = e.st.UserByID(ctx, u.ID)
	if u.SSOLinked || !u.UsesSSO() {
		t.Fatalf("not remembered: %+v", u)
	}
	if e.srv.mayEnroll(httptest.NewRecorder(), req(), u) {
		t.Fatal("the master password is enough")
	}
	if !e.srv.mayEnroll(httptest.NewRecorder(), confirmed, u) {
		t.Fatal("refused after the provider")
	}
	if code, page := admin.get(fmt.Sprintf("/users/%d", u.ID)); code != http.StatusOK || !strings.Contains(page, "/reset-sso") {
		t.Fatal("no way to reset it")
	}
	admin.form(fmt.Sprintf("/users/%d/reset-sso", u.ID), nil)
	if u, _ = e.st.UserByID(ctx, u.ID); u.UsesSSO() {
		t.Fatal("not reset")
	}
}

// AU5: a new master password set with the present one does not open the
// daily limit of wrong codes again.
func TestCodeLimitOutlivesPasswordChange(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	for range maxWrongCodes {
		e.srv.guard.wrongCode(admin.email)
	}
	cur, _ := admin.authKey(admin.email, admin.pw)
	salt := vaultcrypto.Random(16)
	mk, _ := vaultcrypto.MasterKey(admin.pw, salt, fastKDF)
	wa, _ := vaultcrypto.Seal(vaultcrypto.Derive(mk, vaultcrypto.InfoWrap), admin.keys.account, vaultcrypto.AADAccountKey())
	keys := store.Keys{KDF: fastKDF, Salt: b64(salt), Auth: b64(vaultcrypto.Derive(mk, vaultcrypto.InfoAuth)), WrappedAccountKey: wa}
	admin.must("POST", "/api/account/password", changePasswordReq{CurrentAuth: cur, Keys: keys}, nil)
	if !e.srv.guard.codesOver(admin.email) {
		t.Fatal("open again")
	}
}

// AU6: a recovery key is a way into the account: it needs the second factor
// (but for the one offered at the sign-up), and the user hears of it.
func TestRecoveryKeyNeedsFactor(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	var mu sync.Mutex
	var mails []string
	e.srv.MailSender = func(_ []string, subject, body string) error {
		mu.Lock()
		defer mu.Unlock()
		mails = append(mails, subject+"\n"+body)
		return nil
	}
	if err := e.st.SetSetting(ctx, settingEmail, EmailSettings{Enabled: true, Host: "mail.example.com", Port: 25, Security: "none", From: "pz@example.com", To: []string{"it@example.com"}}); err != nil {
		t.Fatal(err)
	}
	heard := func(what string) {
		t.Helper()
		for range 100 {
			mu.Lock()
			ok := strings.Contains(strings.Join(mails, "\n"), what)
			mu.Unlock()
			if ok {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no mail %q", what)
	}
	cur, _ := admin.authKey(admin.email, admin.pw)
	bundle := func(f factorReq) recoveryReq {
		raw, _ := vaultcrypto.ParseRecoveryKey(vaultcrypto.NewRecoveryKey())
		rw, _ := vaultcrypto.Seal(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryWrap), admin.keys.account, vaultcrypto.AADAccountKey())
		return recoveryReq{factorReq: f, RecoveryAuth: b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth)), RecoveryWrappedKey: rw}
	}
	admin.must("POST", "/api/account/recovery", bundle(factorReq{CurrentAuth: cur}), nil)
	heard("A recovery key was made")
	// another one, and none, only with a code
	if code, _ := admin.do("POST", "/api/account/recovery", bundle(factorReq{CurrentAuth: cur}), nil); code != http.StatusForbidden {
		t.Fatalf("without a code: %d", code)
	}
	if code, _ := admin.do("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur, Code: "000000"}}, nil); code != http.StatusForbidden {
		t.Fatalf("removed with a wrong code: %d", code)
	}
	admin.must("POST", "/api/account/recovery", bundle(factorReq{CurrentAuth: cur, Code: admin.code()}), nil)
	admin.must("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur, Code: admin.code()}}, nil)
	heard("The recovery key of your PassZit account was removed")
	// none, but the account is no longer new
	e.clock = e.clock.Add(firstRecovery)
	admin.login()
	if code, _ := admin.do("POST", "/api/account/recovery", bundle(factorReq{CurrentAuth: cur}), nil); code != http.StatusForbidden {
		t.Fatalf("an old account without a code: %d", code)
	}
	// the password it was checked against is no longer the one, or the
	// session ended: nothing is stored
	u, _ := e.st.UserByEmail(ctx, admin.email)
	b := bundle(factorReq{})
	checked, _, err := e.st.VerifyAuth(ctx, u.ID, cur)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetRecovery(ctx, u.ID, b.RecoveryAuth, b.RecoveryWrappedKey, "", checked+"x"); !errors.Is(err, store.ErrStale) {
		t.Fatalf("another password: %v", err)
	}
	if err := e.st.SetRecovery(ctx, u.ID, b.RecoveryAuth, b.RecoveryWrappedKey, "ended", checked); !errors.Is(err, store.ErrStale) {
		t.Fatalf("an ended session: %v", err)
	}
	if u, _ = e.st.UserByID(ctx, u.ID); u.HasRecovery {
		t.Fatal("stored")
	}
}

// AU7: the first app is not stored once the sign-in it belongs to ended.
func TestEnrollAfterSessionEnded(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(ctx, admin.email)
	if err := e.st.ResetTwoFactor(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	_, x, err := e.st.CreateSession(ctx, u.ID, store.StageMFA, time.Minute, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteSession(ctx, x.Hash); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, u.ID, x.Hash, "JBSWY3DPEHPK3PXP", 1, []string{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stored after the end: %v", err)
	}
	if u, _ = e.st.UserByID(ctx, u.ID); u.TOTPEnabled {
		t.Fatal("on")
	}
}

// AU8: the end date of an account in Active Directory.
func TestADExpired(t *testing.T) {
	now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	at := func(x time.Time) string { return strconv.FormatInt((x.Unix()+11644473600)*1e7, 10) }
	for v, want := range map[string]bool{"": false, "0": false, "9223372036854775807": false, "x": false, "-1": false,
		at(now.Add(time.Hour)): false, at(now): true, at(now.Add(-24 * time.Hour)): true, "133480224000000000": true} {
		if adExpired(v, now) != want {
			t.Errorf("%q: %v", v, !want)
		}
	}
}

// An approved change is finished, and its result noted, also when the one who
// approves closes the browser while it waits for its turn.
func TestApprovalFinishesWithoutBrowser(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.fourEyes()
	admin.form("/settings/policy", policyForm(url.Values{"four_eyes": {"1"}, "trash_days": {"11"}}))
	ap := lastApproval(t, e)
	e.srv.adminTurn <- struct{}{}
	req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("%s/approvals/%d/approve", e.ts.URL, ap.ID), nil)
	req.Header.Set("Origin", e.ts.URL)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	gone, leave := context.WithTimeout(ctx, 500*time.Millisecond)
	defer leave()
	if _, err := second.hc.Do(req.WithContext(gone)); err == nil {
		t.Fatal("it did not wait")
	}
	<-e.srv.adminTurn
	for range 200 {
		if e.srv.policy(ctx).TrashDays == 11 && lastApproval(t, e).Result != "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("trash %d days, approval %+v", e.srv.policy(ctx).TrashDays, lastApproval(t, e))
}

// The members of a group are saved only over those the decision was made for
// (the company directory may take somebody out at the same time).
func TestGroupMembersAsSeen(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bob, _ := e.st.UserByEmail(ctx, "bob@example.com")
	gid, err := e.st.SaveGroup(ctx, 0, "ops", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.ChangeGroupMembers(ctx, gid, []int64{bob.ID}, []int64{bob.ID}); !errors.Is(err, store.ErrStale) {
		t.Fatalf("written back: %v", err)
	}
	if _, _, err := e.st.ChangeGroupMembers(ctx, gid, []int64{bob.ID, 1}, []int64{}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.ChangeGroupMembers(ctx, gid, []int64{}, []int64{bob.ID, 1}); err != nil {
		t.Fatalf("another order: %v", err)
	}
}

// An account without a recovery key is offered one at its very first sign-in
// and never again; no code is "enter a code", not a wrong one.
func TestOfferRecovery(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	if err := e.st.SetSetting(t.Context(), settingSSO, SSOSettings{Protocol: "oidc", Label: "Company", Required: true}); err != nil {
		t.Fatal(err)
	}
	bob := e.client()
	_, page := admin.form("/users/invite", url.Values{"email": {"bob@example.com"}, "role": {"user"}})
	tok := page[strings.Index(page, "/invite/")+8:]
	body := bob.newAccount("bob@example.com", "Bob-Master-Password-22")
	body["invite"] = tok[:strings.IndexAny(tok, "<\"")]
	bob.must("POST", "/api/invite", body, nil)
	if err := e.st.SetSetting(t.Context(), settingSSO, SSOSettings{}); err != nil {
		t.Fatal(err)
	}
	a, _ := bob.authKey(bob.email, bob.pw)
	bob.must("POST", "/api/login", loginReq{Email: bob.email, Auth: a}, nil)
	var en enrollResp
	bob.must("GET", "/api/login/enroll", nil, &en)
	bob.totp = en.Secret
	var done enrollDone
	bob.must("POST", "/api/login/enroll", codeReq{Code: bob.code()}, &done)
	if !done.First || done.Next != "done" {
		t.Fatalf("not offered at the first sign-in: %+v", done.loginResp)
	}
	bob.must("POST", "/api/login", loginReq{Email: bob.email, Auth: a}, nil)
	var lr loginResp
	bob.must("POST", "/api/login/2fa", codeReq{Code: bob.code()}, &lr)
	if lr.First {
		t.Fatal("offered again")
	}
	e.clock = e.clock.Add(firstRecovery)
	admin.login()
	cur, _ := admin.authKey(admin.email, admin.pw)
	for range 30 {
		if code, body := admin.do("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur}}, nil); code != http.StatusForbidden || !strings.Contains(body, "Enter a code") {
			t.Fatalf("without a code: %d %s", code, body)
		}
	}
	admin.must("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur, Code: admin.code()}}, nil)
}
