package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// groupManager makes a vault that bob alone manages, through a group.
func groupManager(t *testing.T, e *env, admin, bob *client, group string) (vid string, gid, bobID int64) {
	t.Helper()
	ctx := context.Background()
	vid, vkey := sharedVault(t, admin, "Ops")
	gid, err := e.st.SaveGroup(ctx, 0, group, "")
	if err != nil {
		t.Fatal(err)
	}
	bobID, pub := admin.directoryKey(bob.email)
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bobID}); err != nil {
		t.Fatal(err)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil)
	wk, _ := vaultcrypto.SealTo(pub, vkey, vaultcrypto.AADVaultKey(vid))
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, WrappedKey: wk, GroupID: &gid}, nil)
	adminID, _ := admin.directoryKey(admin.email)
	admin.must("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, adminID), nil, nil)
	return vid, gid, bobID
}

func hasVault(c *client, vid string) bool {
	for _, v := range c.sync(0).Vaults {
		if v.ID == vid {
			return true
		}
	}
	return false
}

// The company directory takes the last manager out of the group: no access,
// but the key is held, and back in a group of the vault they manage it again.
func TestLastManagerComesBack(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, gid, bobID := groupManager(t, e, admin, bob, "Ops managers")
	item := newUUID()
	bob.sync(0)
	bob.must("PUT", "/api/items/"+item, putItemReq{VaultID: vid, Data: bob.sealItem(vid, item, map[string]any{"name": "router"})}, nil)

	if n, err := e.st.SetUserGroups(ctx, bobID, nil); err != nil || n != 1 {
		t.Fatalf("out of the group: %d %v", n, err)
	}
	if hasVault(bob, vid) {
		t.Fatal("bob still has the vault")
	}
	if code, _ := bob.do("GET", "/api/vaults/"+vid+"/members", nil, nil); code != http.StatusNotFound {
		t.Fatalf("members for the former manager: %d", code)
	}
	if code, _ := bob.do("DELETE", "/api/vaults/"+vid, nil, nil); code != http.StatusNotFound {
		t.Fatalf("delete by the former manager: %d", code)
	}
	if _, page := admin.get(fmt.Sprintf("/users/%d", bobID)); !strings.Contains(page, "1 shared vault(s) have no manager") || !strings.Contains(page, "1 shared vault(s) go with the account") {
		t.Fatal("the user page does not say it")
	}
	// another group without the vault changes nothing; the renamed group does
	if _, err := e.st.SaveGroup(ctx, 0, "Others", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetUserGroups(ctx, bobID, []string{"others"}); err != nil || hasVault(bob, vid) {
		t.Fatalf("a group without the vault gave it: %v", err)
	}
	if _, err := e.st.SaveGroup(ctx, gid, "New name", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SetUserGroups(ctx, bobID, []string{"new name"}); err != nil {
		t.Fatal(err)
	}
	if m := memberOf(t, bob, vid, bob.email); m.Rights != "manage" || m.GroupID == nil || *m.GroupID != gid {
		t.Fatalf("back in the group: %+v", m)
	}
	found := false
	for _, it := range bob.sync(0).Items {
		if it.ID == item {
			_, err := vaultcrypto.Open(bob.vaults[vid], it.Data, vaultcrypto.AADItem(vid, item))
			found = err == nil
		}
	}
	if !found {
		t.Fatal("the item does not open after the way back")
	}
	if n, _ := e.st.HeldVaults(ctx, bobID); n != 0 {
		t.Fatalf("%d keys still held", n)
	}
	// with the account goes a vault nobody else has a key of
	if _, err := e.st.SetUserGroups(ctx, bobID, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteUser(ctx, bobID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM vaults WHERE id=$1`, vid).Scan(&n); err != nil || n != 0 {
		t.Fatalf("vault nobody can open is left: %d %v", n, err)
	}
}

// The last member does not leave (and so delete) a vault while people of a
// group wait for their key.
func TestLastMemberWaitsForGroup(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, _ := sharedVault(t, admin, "Ops")
	gid, _ := e.st.SaveGroup(ctx, 0, "Ops", "")
	bobID, _ := admin.directoryKey("bob@example.com")
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bobID}); err != nil {
		t.Fatal(err)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil)
	adminID, _ := admin.directoryKey(admin.email)
	if code, body := admin.do("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, adminID), nil, nil); code != http.StatusConflict || !strings.Contains(body, "wait") {
		t.Fatalf("leaving: %d %s", code, body)
	}
	admin.must("DELETE", fmt.Sprintf("/api/vaults/%s/groups/%d", vid, gid), nil, nil)
	admin.must("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, adminID), nil, nil)
}

// A directory that never names groups does not take them away.
func TestLDAPGroupsNeverSent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	c := LDAPSettings{URL: "ldaps://dc", BaseDN: "dc=x"}
	if e.srv.ldapGroupsKnown(ctx, c, false) {
		t.Fatal("no groups, never seen: taken as in no group")
	}
	if !e.srv.ldapGroupsKnown(ctx, c, true) || !e.srv.ldapGroupsKnown(ctx, c, false) {
		t.Fatal("after groups came once")
	}
	c.BaseDN = "dc=y"
	if e.srv.ldapGroupsKnown(ctx, c, false) {
		t.Fatal("another directory counts on its own")
	}
}

// A sign-in whose groups cannot be set stops: it would keep vaults of a
// group the person left.
func TestGroupSyncFailureStopsSignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	if _, err := e.st.SaveGroup(ctx, 0, "Ops", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(ctx, `ALTER TABLE group_members ADD CONSTRAINT broken CHECK (group_id < 0)`); err != nil {
		t.Fatal(err)
	}
	c := SSOSettings{Protocol: "oidc", SyncGroups: true}
	if err := e.st.SetSetting(ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	bob, _ := e.st.UserByEmail(ctx, "bob@example.com")
	w := httptest.NewRecorder()
	e.srv.ssoDone(w, httptest.NewRequest("GET", "/x", nil), c, "bob@example.com", "", []string{"Ops"}, false)
	if e.srv.directoryCheck(confirmedRequest(w), bob, true) == "" {
		t.Fatal("signed in although the groups were not set")
	}
	list, err := e.st.AuditEntries(ctx, store.AuditFilter{Query: "groups.sync.failed", Limit: 5})
	if err != nil || len(list) != 1 {
		t.Fatalf("audit: %d %v", len(list), err)
	}
}

// Everybody who knows the password gets an authenticator secret of their
// own: one looked at earlier gives no codes for the one set up later.
func TestAuthenticatorSecretPerSignIn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(ctx, admin.email)
	if err := e.st.ResetTwoFactor(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	start := func() (*client, string) {
		c := e.client()
		c.email, c.pw = admin.email, admin.pw
		a, _ := c.authKey(c.email, c.pw)
		var lr loginResp
		c.must("POST", "/api/login", loginReq{Email: c.email, Auth: a}, &lr)
		var en, again enrollResp
		c.must("GET", "/api/login/enroll", nil, &en)
		c.must("GET", "/api/login/enroll", nil, &again)
		if lr.Next != "enroll" || en.Secret == "" || en.Secret != again.Secret {
			t.Fatalf("setup: %+v, the same sign-in shows two secrets", lr)
		}
		c.totp = en.Secret
		return c, en.Secret
	}
	_, theirs := start()
	owner, mine := start()
	if theirs == mine {
		t.Fatal("two sign-ins share the secret")
	}
	owner.totp = theirs
	if code, _ := owner.do("POST", "/api/login/enroll", codeReq{Code: owner.code()}, nil); code != http.StatusBadRequest {
		t.Fatalf("a code of the other secret: %d", code)
	}
	owner.totp = mine
	owner.must("POST", "/api/login/enroll", codeReq{Code: owner.code()}, nil)
	if tf, err := e.st.GetTwoFactor(ctx, u.ID); err != nil || !tf.Enabled || len(tf.Apps) != 1 || tf.Apps[0].Secret != mine {
		t.Fatalf("stored: %v %v", tf.Enabled, err)
	}
	owner.login()
}

// The open invitations of an administrator end with the role.
func TestInvitationsEndWithAdministrator(t *testing.T) {
	for _, how := range []string{"demoted", "disabled", "deleted"} {
		t.Run(how, func(t *testing.T) {
			e := newEnv(t)
			ctx := context.Background()
			e.setupAdmin()
			var ids [2]int64
			for i, m := range []string{"eve@example.com", "ann@example.com"} {
				if err := e.st.Pool().QueryRow(ctx, `INSERT INTO users(email, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key) VALUES($1,'admin','{}','s','h','w','p','w') RETURNING id`, m).Scan(&ids[i]); err != nil {
					t.Fatal(err)
				}
			}
			tok, _, err := e.st.CreateInvite(ctx, "eve.private@example.com", store.RoleAdmin, "eve@example.com", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			other, _, err := e.st.CreateInvite(ctx, "new@example.com", store.RoleUser, "ann@example.com", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			switch how {
			case "demoted":
				err = e.st.UpdateUser(ctx, ids[0], "", store.RoleUser, false)
			case "disabled":
				err = e.st.UpdateUser(ctx, ids[0], "", store.RoleAdmin, true)
			case "deleted":
				err = e.st.DeleteUser(ctx, ids[0])
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := e.st.InviteByToken(ctx, tok); !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("the invitation of eve still works: %v", err)
			}
			if _, err := e.st.InviteByToken(ctx, other); err != nil {
				t.Fatalf("the invitation of somebody else ended too: %v", err)
			}
		})
	}
}

// fourEyes switches the rule on with a second administrator.
func fourEyes(t *testing.T, e *env, admin *client) *client {
	t.Helper()
	ctx := context.Background()
	second := e.inviteUser(admin, "second@example.com", "Second-Master-Password-2")
	u, _ := e.st.UserByEmail(ctx, second.email)
	if err := e.st.UpdateUser(ctx, u.ID, "", store.RoleAdmin, false); err != nil {
		t.Fatal(err)
	}
	p := e.srv.policy(ctx)
	p.KDF, p.FourEyes = fastKDF, true
	if err := e.st.SetSetting(ctx, settingPolicy, p); err != nil {
		t.Fatal(err)
	}
	return second
}

func lastApproval(t *testing.T, e *env) store.Approval {
	t.Helper()
	list, err := e.st.Approvals(context.Background())
	if err != nil || len(list) == 0 {
		t.Fatalf("no approval: %v", err)
	}
	return list[0]
}

// An approval does what was shown, or nothing: the state it was asked in
// changed meanwhile, or the one who asked is no administrator any more.
func TestApprovalOfOldState(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	carol := e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	second := fourEyes(t, e, admin)
	bobID, _ := admin.directoryKey(bob.email)
	carolID, _ := admin.directoryKey(carol.email)
	approve := func(want string) {
		t.Helper()
		a := lastApproval(t, e)
		if a.Status != "pending" {
			t.Fatalf("not waiting: %+v", a)
		}
		second.form(fmt.Sprintf("/approvals/%d/approve", a.ID), nil)
		list, _ := e.st.Approvals(ctx)
		for _, x := range list {
			if x.ID == a.ID && x.Status != want {
				t.Fatalf("%s: %s (%s), want %s", x.Summary, x.Status, x.Result, want)
			}
		}
	}
	user := func(id int64) *store.User {
		u, err := e.st.UserByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	path := fmt.Sprintf("/users/%d", bobID)
	// bob was disabled after somebody asked to make him an administrator
	admin.form(path, url.Values{"role": {"admin"}, "display_name": {"Bob"}})
	if a := lastApproval(t, e); len(a.Changes) == 0 || a.Changes[0].Label != "Role" || a.Changes[0].To != "admin" {
		t.Fatalf("the approval does not show the change: %+v", a.Changes)
	}
	if err := e.st.UpdateUser(ctx, bobID, "", store.RoleUser, true); err != nil {
		t.Fatal(err)
	}
	approve("failed")
	if u := user(bobID); u.IsAdmin() || !u.Disabled {
		t.Fatalf("bob after the refused approval: %+v", u)
	}
	if err := e.st.UpdateUser(ctx, bobID, "", store.RoleUser, false); err != nil {
		t.Fatal(err)
	}
	// carol left the group after somebody asked to add bob
	gid, _ := e.st.SaveGroup(ctx, 0, "Ops", "")
	if err := e.st.SetGroupMembers(ctx, gid, []int64{carolID}); err != nil {
		t.Fatal(err)
	}
	both := url.Values{"name": {"Ops"}, "member": {fmt.Sprint(bobID), fmt.Sprint(carolID)}}
	admin.form(fmt.Sprintf("/groups/%d", gid), both)
	if err := e.st.SetGroupMembers(ctx, gid, nil); err != nil {
		t.Fatal(err)
	}
	approve("failed")
	if g, _ := e.st.Group(ctx, gid); len(g.Members) != 0 {
		t.Fatalf("group after the refused approval: %v", g.Members)
	}
	// settings changed meanwhile
	policy := url.Values{"lock_minutes": {"15"}, "clipboard_seconds": {"30"}, "min_password_length": {"12"}, "trash_days": {"30"}, "history_count": {"10"},
		"max_file_mb": {"1"}, "storage_mb": {"2"}, "items_mb": {"100"}, "kdf_m": {"19"}, "kdf_t": {"2"}, "kdf_p": {"1"}}
	if code, _ := admin.form("/settings/policy", policy); code != http.StatusSeeOther {
		t.Fatalf("policy: %d", code)
	}
	a := lastApproval(t, e)
	if !strings.Contains(a.Summary, "four-eyes principle off") || len(a.Changes) == 0 || a.Changes[0].Label != "Four-eyes principle" || a.Changes[0].From != "On" || a.Changes[0].To != "Off" {
		t.Fatalf("switching the rule off is not said first: %q %+v", a.Summary, a.Changes)
	}
	if _, page := second.get("/approvals"); !strings.Contains(page, "<del>On</del>") {
		t.Fatal("the page does not show the change")
	}
	p := e.srv.policy(ctx)
	p.TrashDays = 60
	if err := e.st.SetSetting(ctx, settingPolicy, p); err != nil {
		t.Fatal(err)
	}
	approve("failed")
	if p = e.srv.policy(ctx); !p.FourEyes || p.TrashDays != 60 {
		t.Fatalf("policy after the refused approval: %+v", p)
	}
	// the one who asked is disabled: nothing runs; asked again, it does
	third := e.inviteUser(admin, "third@example.com", "Third-Master-Password-3")
	thirdID, _ := admin.directoryKey(third.email)
	if err := e.st.UpdateUser(ctx, thirdID, "", store.RoleAdmin, false); err != nil {
		t.Fatal(err)
	}
	third.form(path, url.Values{"role": {"admin"}})
	if err := e.st.UpdateUser(ctx, thirdID, "", store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	approve("failed")
	if user(bobID).IsAdmin() {
		t.Fatal("a request of a disabled administrator ran")
	}
	admin.form(path, url.Values{"role": {"admin"}})
	approve("approved")
	if !user(bobID).IsAdmin() {
		t.Fatal("the approval in the same state did not run")
	}
}

// Another name lets other people of the company directory into a group: it
// waits for the second administrator while groups follow a directory.
func TestRenameGroupFourEyes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	second := fourEyes(t, e, admin)
	gid, _ := e.st.SaveGroup(ctx, 0, "Finance", "")
	path := fmt.Sprintf("/groups/%d", gid)
	name := func() string { g, _ := e.st.Group(ctx, gid); return g.Name }
	admin.form(path, url.Values{"name": {"Finances"}})
	if name() != "Finances" {
		t.Fatal("a rename without a directory waits")
	}
	if err := e.st.SetSetting(ctx, settingSSO, SSOSettings{Protocol: "oidc", SyncGroups: true}); err != nil {
		t.Fatal(err)
	}
	admin.form(path, url.Values{"name": {"All staff"}})
	if name() != "Finances" {
		t.Fatal("renamed without the second administrator")
	}
	second.form(fmt.Sprintf("/approvals/%d/approve", lastApproval(t, e).ID), nil)
	if name() != "All staff" {
		t.Fatal("not renamed after the approval")
	}
}

// Saved passwords are not sent to a server they were not entered for.
func TestSavedSecretsStayWithTheirServer(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	mail := url.Values{"enabled": {"on"}, "host": {"mail.example.com"}, "port": {"587"}, "security": {"starttls"}, "username": {"u"}, "password": {"mail-secret"}, "from": {"p@example.com"}, "to": {"a@example.com"}}
	admin.form("/settings/email", mail)
	ldap := url.Values{"enabled": {"1"}, "url": {"ldaps://dc.example.com"}, "bind_dn": {"cn=svc"}, "bind_password": {"ldap-secret"}, "base_dn": {"dc=x"}, "user_filter": {"(mail={email})"}}
	admin.form("/settings/directory/ldap", ldap)
	sso := url.Values{"protocol": {"oidc"}, "issuer": {"https://idp.example.com"}, "client_id": {"id"}, "client_secret": {"sso-secret"}}
	admin.form("/settings/directory/sso", sso)
	sftp := url.Values{"hour": {"3"}, "keep": {"5"}, "passphrase": {"backup-passphrase"}, "passphrase2": {"backup-passphrase"}, "sftp_enabled": {"1"}, "sftp_host": {"nas"}, "sftp_port": {"22"}, "sftp_user": {"b"}, "sftp_password": {"sftp-secret"}, "code": {admin.code()}}
	admin.form("/settings/backup", sftp)
	sftp.Del("code")
	state := func() string {
		m, l, o, b := e.srv.emailSettings(ctx), e.srv.LDAP(ctx), e.srv.SSO(ctx), backupSet(e)
		if m.Password == "" || l.BindPassword == "" || o.ClientSecret == "" || b.SFTP.Password == "" {
			t.Fatal("a secret is not saved")
		}
		return strings.Join([]string{m.Host, m.From, l.URL, l.UserFilter, o.Issuer, o.Label, b.SFTP.Host, fmt.Sprint(b.Keep)}, " ")
	}
	before := state()
	for path, v := range map[string]url.Values{"/settings/email": mail, "/settings/directory/ldap": ldap, "/settings/directory/sso": sso, "/settings/backup": sftp} {
		for _, k := range []string{"password", "bind_password", "client_secret", "sftp_password", "passphrase", "passphrase2"} {
			v.Del(k)
		}
		for _, k := range []string{"host", "url", "issuer", "sftp_host"} {
			if h := v.Get(k); h != "" {
				v.Set(k, strings.Replace(strings.Replace(h, "example.com", "evil.example", 1), "nas", "evil", 1))
				admin.form(path, v)
				v.Set(k, h)
			}
		}
	}
	// not in two steps either: single sign-on off with the new address first
	for _, p := range []string{"", "oidc"} {
		admin.form("/settings/directory/sso", url.Values{"protocol": {p}, "issuer": {"https://idp.evil.example"}, "client_id": {"id"}})
	}
	if c := e.srv.SSO(ctx); c.ClientSecret != "" {
		t.Fatalf("the secret went to %s in two steps", c.Issuer)
	}
	sso.Set("client_secret", "sso-secret")
	admin.form("/settings/directory/sso", sso)
	sso.Del("client_secret")
	if now := state(); now != before {
		t.Fatalf("a new address was taken with the saved secret:\n%s\n%s", before, now)
	}
	// other settings change without typing them again
	mail.Set("from", "other@example.com")
	admin.form("/settings/email", mail)
	ldap.Set("user_filter", "(uid={email})")
	admin.form("/settings/directory/ldap", ldap)
	sso.Set("label", "Company")
	admin.form("/settings/directory/sso", sso)
	sftp.Set("keep", "9")
	admin.form("/settings/backup", sftp)
	if now := state(); now != "mail.example.com other@example.com ldaps://dc.example.com (uid={email}) https://idp.example.com Company nas 9" {
		t.Fatalf("other settings: %s", now)
	}
}

// A recovery that was started ends when the owner changes the password or
// the recovery key, or the account is disabled.
func TestRecoveryEndsWithChange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bobID, _ := admin.directoryKey(bob.email)
	raw := vaultcrypto.Random(20)
	setKey := func(raw []byte) {
		cur, _ := bob.authKey(bob.email, bob.pw)
		rw, _ := vaultcrypto.Seal(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryWrap), bob.keys.account, vaultcrypto.AADAccountKey())
		bob.must("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur, Code: bob.code()}, RecoveryAuth: b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth)), RecoveryWrappedKey: rw}, nil)
	}
	setKey(raw)
	keys := func() store.Keys {
		salt := vaultcrypto.Random(16)
		mk, _ := vaultcrypto.MasterKey("Attacker-Password-1", salt, fastKDF)
		wa, _ := vaultcrypto.Seal(vaultcrypto.Derive(mk, vaultcrypto.InfoWrap), bob.keys.account, vaultcrypto.AADAccountKey())
		return store.Keys{KDF: fastKDF, Salt: b64(salt), Auth: b64(vaultcrypto.Derive(mk, vaultcrypto.InfoAuth)), WrappedAccountKey: wa}
	}
	start := func() (*client, string) {
		x := e.client()
		x.totp = bob.totp
		var st recoverStartResp
		x.must("POST", "/api/recover/start", recoverStartReq{Email: " " + bob.email + " ", RecoveryAuth: b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth)), Code: x.code()}, &st)
		return x, st.Ticket
	}
	refused := func(what string, x *client, ticket string) {
		t.Helper()
		if code, body := x.do("POST", "/api/recover/finish", recoverFinishReq{Ticket: ticket, Keys: keys()}, nil); code != http.StatusUnauthorized {
			t.Fatalf("%s: %d %s", what, code, body)
		}
	}
	x, ticket := start()
	fresh := vaultcrypto.Random(20)
	setKey(fresh)
	refused("after a new recovery key", x, ticket)
	raw = fresh
	x, ticket = start()
	if err := e.st.UpdateUser(ctx, bobID, "", store.RoleUser, true); err != nil {
		t.Fatal(err)
	}
	refused("of a disabled account", x, ticket)
	if err := e.st.UpdateUser(ctx, bobID, "", store.RoleUser, false); err != nil {
		t.Fatal(err)
	}
	x, ticket = start()
	x.must("POST", "/api/recover/finish", recoverFinishReq{Ticket: ticket, Keys: keys()}, nil)
	// spaces around the address do not make another account of it for the limit
	y := e.client()
	for i := 0; i < 60; i++ {
		e.ip = fmt.Sprintf("10.1.%d.1", i)
		code, _ := y.do("POST", "/api/recover/start", recoverStartReq{Email: strings.Repeat(" ", i%20) + bob.email, RecoveryAuth: b64(vaultcrypto.Random(32)), Code: "000000"}, nil)
		if code == http.StatusTooManyRequests {
			return
		}
	}
	t.Fatal("the limit per account does not hold with spaces")
}

// An account linked to the identity provider sets up an authenticator app
// only after the provider confirmed the person.
func TestEnrollNeedsSingleSignOn(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bobID, _ := admin.directoryKey(bob.email)
	idp := newFakeIdP(t)
	if err := e.st.SetSetting(ctx, settingSSO, SSOSettings{Protocol: "oidc", Label: "Company", Issuer: idp.srv.URL, ClientID: "passzit", ClientSecret: e.st.SealSecret("settings.sso.client", "secret")}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ResetTwoFactor(ctx, bobID); err != nil {
		t.Fatal(err)
	}
	idp.email = bob.email
	login := func(c *client) string {
		a, _ := c.authKey(bob.email, bob.pw)
		var lr loginResp
		c.must("POST", "/api/login", loginReq{Email: bob.email, Auth: a}, &lr)
		return lr.Next
	}
	first := e.client()
	first.ssoSignIn(idp)
	if next := login(first); next != "done" {
		t.Fatalf("single sign-on: %s", next)
	}
	if u, _ := e.st.UserByID(ctx, bobID); !u.SSOLinked {
		t.Fatal("not linked")
	}
	// the master password alone
	thief := e.client()
	if next := login(thief); next != "enroll" {
		t.Fatalf("password only: %s", next)
	}
	if code, body := thief.do("GET", "/api/login/enroll", nil, nil); code != http.StatusForbidden || !strings.Contains(body, "Company") {
		t.Fatalf("setup without the provider: %d %s", code, body)
	}
	if code, _ := thief.do("POST", "/api/login/enroll", codeReq{Code: "000000"}, nil); code != http.StatusForbidden {
		t.Fatalf("finish without the provider: %d", code)
	}
	// from My account, through the provider
	if _, page := first.get("/account"); !strings.Contains(page, "/login/sso?authenticator=1") {
		t.Fatal("My account does not offer the setup")
	}
	first.rawGet("/login/sso?authenticator=1")
	u, _ := url.Parse(e.ts.URL + "/login")
	jar := first.hc.Jar.Cookies(u)
	again := e.client()
	again.ssoSignIn(idp)
	again.hc.Jar.SetCookies(u, []*http.Cookie{cookieNamed(jar, enrollCookie)})
	if next := login(again); next != "enroll" {
		t.Fatalf("asked for the setup: %s", next)
	}
	again.enroll()
}

func cookieNamed(l []*http.Cookie, name string) *http.Cookie {
	for _, c := range l {
		if c.Name == name {
			return c
		}
	}
	return &http.Cookie{Name: "none", Value: "x"}
}

// The held key of a last manager stays the way back: another member cannot
// delete the vault by leaving, a group with fewer rights does not use it up,
// the group that leads back is not deleted, and a disabled manager counts.
func TestHeldKeyIsNotLost(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	carol := e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	held := func(id int64) int { t.Helper(); n, err := e.st.HeldVaults(ctx, id); must(t, err); return n }
	vid, gid, bobID := groupManager(t, e, admin, bob, "Managers")
	bob.sync(0)
	carolID := addMember(t, bob, vid, bob.vaults[vid], carol.email, "view", nil)
	readers, err := e.st.SaveGroup(ctx, 0, "Readers", "")
	must(t, err)
	bob.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: readers, Rights: "view"}, nil)
	// from the managers' group to the readers' one
	_, err = e.st.SetUserGroups(ctx, bobID, []string{"readers"})
	must(t, err)
	if m := memberOf(t, bob, vid, bob.email); m.Rights != "view" || held(bobID) != 1 {
		t.Fatalf("in the readers' group: %+v, held %d", m, held(bobID))
	}
	var oe *store.OrphanError
	if err := e.st.DeleteGroup(ctx, gid); !errors.As(err, &oe) || oe.Vaults != 1 || len(oe.Users) != 1 || oe.Users[0] != bob.email {
		t.Fatalf("deleting the group that leads back: %v", err)
	}
	_, err = e.st.SetUserGroups(ctx, bobID, nil)
	must(t, err)
	if code, body := carol.do("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, carolID), nil, nil); code != http.StatusConflict || !strings.Contains(body, "delete the vault") {
		t.Fatalf("the last member leaves: %d %s", code, body)
	}
	_, err = e.st.SetUserGroups(ctx, bobID, []string{"readers", "managers"})
	must(t, err)
	if m := memberOf(t, bob, vid, bob.email); m.Rights != "manage" || held(bobID) != 0 {
		t.Fatalf("back in both groups: %+v, held %d", m, held(bobID))
	}
	// a sole manager who is disabled: no longer lost without a word
	vid2, gid2, _ := groupManager(t, e, admin, carol, "Carol only")
	must(t, e.st.UpdateUser(ctx, carolID, "", store.RoleUser, true))
	if err := e.st.SetGroupMembers(ctx, gid2, nil); !errors.As(err, &oe) {
		t.Fatalf("a disabled sole manager out of the group: %v", err)
	}
	_, err = e.st.SetUserGroups(ctx, carolID, nil)
	must(t, err)
	if held(carolID) != 1 {
		t.Fatal("the key of the disabled sole manager is gone")
	}
	must(t, e.st.UpdateUser(ctx, carolID, "", store.RoleUser, false))
	must(t, e.st.SetGroupMembers(ctx, gid2, []int64{carolID}))
	carol.login()
	if m := memberOf(t, carol, vid2, carol.email); m.Rights != "manage" {
		t.Fatalf("enabled and back: %+v", m)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// A file is removed only from the item it belongs to: another item may hold a
// reference somebody planted, with the right id.
func TestFileRemovedFromItsItemOnly(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	pv := admin.personal()
	var items [2]string
	for i := range items {
		items[i] = newUUID()
		admin.must("PUT", "/api/items/"+items[i], putItemReq{VaultID: pv, Data: admin.sealItem(pv, items[i], map[string]any{"name": "x"})}, nil)
	}
	blob := vaultcrypto.Random(100)
	blob[0] = 1
	f := newUUID()
	if code, _ := admin.raw("PUT", "/api/items/"+items[0]+"/files/"+f, blob); code != http.StatusOK {
		t.Fatalf("upload: %d", code)
	}
	if code, _ := admin.do("DELETE", "/api/files/"+f+"?item="+items[1], nil, nil); code != http.StatusNotFound {
		t.Fatalf("removed through another item: %d", code)
	}
	admin.must("DELETE", "/api/files/"+f+"?item="+items[0], nil, nil)
}

// A request of a manager that was on its way when the account was disabled
// changes nothing: the vault would get members but no manager.
func TestDisabledManagerChangesNothing(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	vid, vkey := sharedVault(t, bob, "Bob's")
	bobID, _ := admin.directoryKey(bob.email)
	carolID, pub := admin.directoryKey("carol@example.com")
	must(t, e.st.UpdateUser(ctx, bobID, "", store.RoleUser, true))
	wk, _ := vaultcrypto.SealTo(pub, vkey, vaultcrypto.AADVaultKey(vid))
	ver := 1
	if _, err := e.st.PutMember(ctx, bobID, bob.email, vid, store.MemberChange{UserID: carolID, WrappedKey: wk, Rights: "view", KeyVersion: &ver}); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("member added by a disabled manager: %v", err)
	}
}
