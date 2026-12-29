package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Parallel guesses of the second factor share one limit per sign-in; the
// sign-in ends with it, for the web vault and for extensions.
func TestSecondFactorAttempts(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	right, _ := admin.authKey(admin.email, admin.pw)
	c := e.client()
	var lr loginResp
	c.must("POST", "/api/login", map[string]string{"email": admin.email, "auth": right}, &lr)
	var mu sync.Mutex
	n := map[int]int{}
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			code, _ := c.do("POST", "/api/login/2fa", map[string]string{"code": "000000"}, nil)
			mu.Lock()
			n[code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if n[http.StatusUnauthorized] > store.MaxMFAAttempts+10 || n[http.StatusTooManyRequests] == 0 || n[http.StatusOK] > 0 {
		t.Fatalf("answers %v", n)
	}
	var wrong int
	if err := e.st.Pool().QueryRow(t.Context(), `SELECT count(*) FROM audit_log WHERE action='login.failed' AND detail LIKE 'wrong second-factor%'`).Scan(&wrong); err != nil || wrong > store.MaxMFAAttempts {
		t.Fatalf("%d codes were checked (%v)", wrong, err)
	}
	// even the right code does not finish that sign-in any more
	c.totp = admin.totp
	if code, _ := c.do("POST", "/api/login/2fa", map[string]string{"code": c.code()}, nil); code == http.StatusOK {
		t.Fatal("the ended sign-in still works")
	}
	// an extension: the fifth wrong code ends it, the right one before works
	var er extLoginResp
	if code := e.bearer("", "POST", "/api/ext/login", extLoginReq{Email: admin.email, Auth: right, Device: "T"}, &er); code != http.StatusOK || er.Next != "2fa" {
		t.Fatalf("extension: %d %+v", code, er)
	}
	for i := 1; i <= store.MaxMFAAttempts; i++ {
		want := http.StatusUnauthorized
		if i == store.MaxMFAAttempts {
			want = http.StatusTooManyRequests
		}
		if code := e.bearer(er.Token, "POST", "/api/ext/login/2fa", map[string]string{"code": "000000"}, nil); code != want {
			t.Fatalf("extension, wrong code %d: %d", i, code)
		}
	}
	if code := e.bearer(er.Token, "POST", "/api/ext/login/2fa", map[string]string{"code": c.code()}, nil); code != http.StatusUnauthorized {
		t.Fatalf("extension, ended sign-in: %d", code)
	}
}

// newKeys are the keys of a new master password.
func (c *client) newKeys(pw string) store.Keys {
	salt := vaultcrypto.Random(16)
	mk, _ := vaultcrypto.MasterKey(pw, salt, fastKDF)
	wa, _ := vaultcrypto.Seal(vaultcrypto.Derive(mk, vaultcrypto.InfoWrap), c.keys.account, vaultcrypto.AADAccountKey())
	return store.Keys{KDF: fastKDF, Salt: b64(salt), Auth: b64(vaultcrypto.Derive(mk, vaultcrypto.InfoAuth)), WrappedAccountKey: wa}
}

// Two changes of the master password that checked the same old one: only
// one is applied, the other is told.
func TestMasterPasswordRace(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	ctx := t.Context()
	cur, _ := admin.authKey(admin.email, admin.pw)
	u, err := e.st.UserByEmail(ctx, admin.email)
	if err != nil {
		t.Fatal(err)
	}
	checked, ok, err := e.st.VerifyAuth(ctx, u.ID, cur)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	k1, k2 := admin.newKeys("First-New-Password-1"), admin.newKeys("Second-New-Password-2")
	if err := e.st.SetMasterKeys(ctx, u.ID, k1, "", checked); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetMasterKeys(ctx, u.ID, k2, "", checked); err != store.ErrStale {
		t.Fatalf("second change: %v", err)
	}
	if _, ok, _ := e.st.VerifyAuth(ctx, u.ID, k1.Auth); !ok {
		t.Fatal("the first change is gone")
	}
}

// A recovery whose last step failed can be finished with the same ticket.
func TestRecoveryTicketSurvivesFailure(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	cur, _ := admin.authKey(admin.email, admin.pw)
	raw := vaultcrypto.Random(20)
	ra := b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth))
	rw, _ := vaultcrypto.Seal(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryWrap), admin.keys.account, vaultcrypto.AADAccountKey())
	admin.must("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur}, RecoveryAuth: ra, RecoveryWrappedKey: rw}, nil)
	r := e.client()
	r.totp = admin.totp
	var st recoverStartResp
	r.must("POST", "/api/recover/start", recoverStartReq{Email: admin.email, RecoveryAuth: ra, Code: r.code()}, &st)
	bad := admin.newKeys("Recovered-Password-1")
	bad.Salt = "x"
	if code, _ := r.do("POST", "/api/recover/finish", recoverFinishReq{Ticket: st.Ticket, Keys: bad}, nil); code != http.StatusBadRequest {
		t.Fatalf("bad keys: %d", code)
	}
	good := recoverFinishReq{Ticket: st.Ticket, Keys: admin.newKeys("Recovered-Password-1")}
	r.must("POST", "/api/recover/finish", good, nil)
	if code, _ := r.do("POST", "/api/recover/finish", good, nil); code != http.StatusUnauthorized {
		t.Fatalf("ticket used twice: %d", code)
	}
}

// One address may have only so many password checks waiting; others go on.
func TestHashGatePerAddress(t *testing.T) {
	e := newEnv(t)
	req := func(ip string) *http.Request {
		r := httptest.NewRequest("POST", "/api/login", nil)
		r.RemoteAddr = ip + ":1"
		return r
	}
	var free []func()
	for i := range hashesPerAddress {
		f, ok := e.srv.hashGate(httptest.NewRecorder(), req("10.9.9.9"))
		if !ok {
			t.Fatalf("request %d refused", i)
		}
		free = append(free, f)
	}
	w := httptest.NewRecorder()
	if _, ok := e.srv.hashGate(w, req("10.9.9.9")); ok || w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("one too many: %d", w.Code)
	}
	if f, ok := e.srv.hashGate(httptest.NewRecorder(), req("10.9.9.8")); !ok {
		t.Fatal("another address refused")
	} else {
		f()
	}
	for _, f := range free {
		f()
	}
	hashGates.mu.Lock()
	defer hashGates.mu.Unlock()
	if len(hashGates.n) != 0 {
		t.Fatalf("addresses left: %v", hashGates.n)
	}
}

// A password-protected secret link: a wrong password does not count, a
// server without a free slot says so and does not count a failure.
func TestSendPasswordChecked(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	key := b64(vaultcrypto.Random(32))
	id := b64(vaultcrypto.Random(16))
	admin.must("POST", "/api/sends", createSendReq{ID: id, Data: b64Encode(sealedBlob(200)), Auth: key, MaxViews: 1, Hours: 1}, nil)
	c := e.client()
	if code, _ := c.do("POST", "/api/send/"+id+"/open", openSendReq{Auth: b64(vaultcrypto.Random(32))}, nil); code != http.StatusForbidden {
		t.Fatalf("wrong password: %d", code)
	}
	if _, _, err := e.st.OpenSend(t.Context(), id, "", func(string) (bool, error) { return false, auth.ErrBusy }); err != auth.ErrBusy {
		t.Fatalf("busy: %v", err)
	}
	c.must("POST", "/api/send/"+id+"/open", openSendReq{Auth: key}, nil)
	if code, _ := c.do("POST", "/api/send/"+id+"/open", openSendReq{Auth: key}, nil); code != http.StatusGone {
		t.Fatalf("opened twice: %d", code)
	}
}

// shareWith makes a shared vault of c with one more member and returns its
// id and key.
func (c *client) newShared(name string) (string, []byte) {
	vid, key := newUUID(), vaultcrypto.Random(32)
	data, _ := vaultcrypto.Seal(key, []byte(name), vaultcrypto.AADVaultName(vid))
	self, _ := vaultcrypto.SealTo(c.keys.public, key, vaultcrypto.AADVaultKey(vid))
	c.must("POST", "/api/vaults", map[string]string{"id": vid, "data": data, "wrapped_key": self}, nil)
	c.sync(0)
	return vid, key
}

func (c *client) share(vid string, key []byte, email, rights string) int64 {
	id, pub := c.directoryKey(email)
	w, _ := vaultcrypto.SealTo(pub, key, vaultcrypto.AADVaultKey(vid))
	c.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: id, WrappedKey: w, Rights: rights}, nil)
	return id
}

// A person added with a key that was replaced meanwhile is refused: they
// could read nothing, and what they save nobody else could.
func TestNewMemberGetsCurrentKey(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	vid, key := admin.newShared("Team")
	bob, pub := admin.directoryKey("bob@example.com")
	w, _ := vaultcrypto.SealTo(pub, key, vaultcrypto.AADVaultKey(vid))
	old, now := 1, 2
	if _, err := e.st.Pool().Exec(t.Context(), `UPDATE vaults SET key_version=2 WHERE id=$1`, vid); err != nil {
		t.Fatal(err)
	}
	m := store.MemberChange{UserID: bob, WrappedKey: w, Rights: "edit", KeyVersion: &old}
	if code, body := admin.do("PUT", "/api/vaults/"+vid+"/members", m, nil); code != http.StatusConflict {
		t.Fatalf("old key: %d %s", code, body)
	}
	m.KeyVersion = &now
	admin.must("PUT", "/api/vaults/"+vid+"/members", m, nil)
}

// An item moved on twice disappears for the members of every vault it was
// in, also for those who did not sync in between.
func TestItemMovedTwiceIsRemoved(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	a, ka := admin.newShared("A")
	b, _ := admin.newShared("B")
	c, _ := admin.newShared("C")
	admin.share(a, ka, "bob@example.com", "view")
	item := newUUID()
	var r revResp
	admin.must("PUT", "/api/items/"+item, putItemReq{VaultID: a, Data: admin.sealItem(a, item, map[string]any{"name": "x"})}, &r)
	before := bob.sync(0)
	if len(before.Items) != 1 {
		t.Fatalf("bob sees %d items", len(before.Items))
	}
	for _, to := range []string{b, c} {
		admin.must("POST", "/api/items/"+item+"/move", moveReq{VaultID: to, Data: admin.sealItem(to, item, map[string]any{"name": "x"}), Revision: r.Revision}, &r)
	}
	s := bob.sync(before.Revision)
	if !s.Full && !slices.Contains(s.Removed, item) {
		t.Fatalf("bob is not told: %+v", s)
	}
	// back into A: bob has it again, in the same sync as the removal
	admin.must("POST", "/api/items/"+item+"/move", moveReq{VaultID: a, Data: admin.sealItem(a, item, map[string]any{"name": "x"}), Revision: r.Revision}, &r)
	if s := bob.sync(before.Revision); len(s.Items) != 1 || s.Items[0].ID != item {
		t.Fatalf("after moving it back: %+v", s)
	}
}

// Two administrators who disable each other at the same moment: one stays.
func TestAdminsDisableEachOther(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	ctx := t.Context()
	a, _ := e.st.UserByEmail(ctx, admin.email)
	b, _ := e.st.UserByEmail(ctx, "bob@example.com")
	for range 5 {
		for _, u := range []*store.User{a, b} {
			if err := e.st.UpdateUser(ctx, u.ID, "", store.RoleAdmin, false); err != nil {
				t.Fatal(err)
			}
		}
		var wg sync.WaitGroup
		for _, u := range []*store.User{a, b} {
			wg.Go(func() { _ = e.st.UpdateUser(ctx, u.ID, "", store.RoleAdmin, true) })
		}
		wg.Wait()
		var n int
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("%d administrators left (%v)", n, err)
		}
	}
}

// A sign-in that was ended while its code was checked gives no session.
func TestEndedSignInNotPromoted(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(t.Context(), admin.email)
	_, x, err := e.st.CreateSession(t.Context(), u.ID, store.StageMFA, store.MFATimeout, "10.0.0.1", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteSession(t.Context(), x.Hash); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.PromoteSession(t.Context(), x, time.Hour); err != store.ErrNotFound {
		t.Fatalf("promoted: %v", err)
	}
}

// Entra ID leaves the groups out when there are too many: such a sign-in
// says nothing about them.
func TestGroupOverage(t *testing.T) {
	for _, c := range []struct {
		claims map[string]any
		want   bool
	}{
		{map[string]any{"groups": []any{"a"}}, false},
		{map[string]any{}, false},
		{map[string]any{"_claim_names": map[string]any{"groups": "src1"}}, true},
		{map[string]any{"hasgroups": true}, true},
		{map[string]any{"hasgroups": "false"}, false},
	} {
		if got := oidcOverage(c.claims); got != c.want {
			t.Errorf("%v: %v", c.claims, got)
		}
	}
}

// Inviting an administrator with the four-eyes rule: the one who approves
// gets the page with the link, with this console's address in it.
func TestApprovedInviteShowsLink(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	p := DefaultPolicy
	p.KDF, p.FourEyes = fastKDF, true
	_ = e.st.SetSetting(t.Context(), settingPolicy, p)
	if code, page := admin.form("/users/invite", url.Values{"email": {"third@example.com"}, "role": {"admin"}}); code != http.StatusSeeOther {
		t.Fatalf("held invite: %d %s", code, page)
	}
	list, _ := e.st.Approvals(t.Context())
	code, page := second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	host := strings.TrimPrefix(e.ts.URL, "http://")
	if code != http.StatusOK || !strings.Contains(page, host+"/invite/") || strings.Contains(page, "example.com/invite/") {
		t.Fatalf("approved invite: %d, link shown %v", code, strings.Contains(page, "/invite/"))
	}
}
