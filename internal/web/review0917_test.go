package web

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// confirmedRequest is a request of the browser that got the answer w of a
// single sign-on.
func confirmedRequest(w *httptest.ResponseRecorder) *http.Request {
	r := httptest.NewRequest("POST", "/api/login", nil)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge >= 0 {
			r.AddCookie(ck)
		}
	}
	return r
}

func newLinkID() string { return b64(vaultcrypto.Random(16)) }

// A link that was cut on its way does not use the secret up.
func TestCutSecretLink(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	id, link, pw := newLinkID(), b64(vaultcrypto.Random(32)), b64(vaultcrypto.Random(32))
	admin.must("POST", "/api/sends", createSendReq{ID: id, Data: b64Encode(sealedBlob(100)), Link: link, Auth: pw, MaxViews: 1, Hours: 1}, nil)
	anon := e.client()
	open := func(q openSendReq) int {
		code, _ := anon.do("POST", "/api/send/"+id+"/open", q, nil)
		return code
	}
	for _, l := range []string{"", b64(vaultcrypto.Random(32)), "x"} {
		for range 3 { // more than the sign-in guard allows for wrong passwords
			if code := open(openSendReq{Link: l, Auth: pw}); code != http.StatusBadRequest {
				t.Fatalf("link value %q: %d", l, code)
			}
		}
	}
	if code := open(openSendReq{Link: link, Auth: b64(vaultcrypto.Random(32))}); code != http.StatusForbidden {
		t.Fatalf("wrong password: %d", code)
	}
	if code := open(openSendReq{Link: link, Auth: pw}); code != http.StatusOK {
		t.Fatalf("the whole link: %d", code)
	}
	if code, _ := admin.do("POST", "/api/sends", createSendReq{ID: newLinkID(), Data: b64Encode(sealedBlob(100)), Link: "short", MaxViews: 1, Hours: 1}, nil); code != http.StatusBadRequest {
		t.Fatalf("a link value of the wrong length: %d", code)
	}
}

// Wrong passwords count per link, from whatever address they come.
func TestSecretLinkPasswordThrottle(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	id, other, pw := newLinkID(), newLinkID(), b64(vaultcrypto.Random(32))
	for _, x := range []string{id, other} {
		admin.must("POST", "/api/sends", createSendReq{ID: x, Data: b64Encode(sealedBlob(100)), Auth: pw, MaxViews: 3, Hours: 1}, nil)
	}
	for i := range 4 * DefaultSecurity.MaxAttempts {
		e.srv.guard.fail(t.Context(), fmt.Sprintf("192.0.2.%d", i), "send:"+id, "secret link password")
	}
	anon := e.client()
	// the sign-in does not count for a link
	for range DefaultSecurity.MaxAttempts - 1 {
		anon.do("POST", "/api/login", loginReq{Email: "send:" + other, Auth: pw}, nil)
	}
	if n := len(e.srv.guard.users["send:"+other]); n != 0 {
		t.Fatalf("%d failed sign-ins count for a link", n)
	}
	if code, _ := anon.do("POST", "/api/send/"+id+"/open", openSendReq{Auth: pw}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("a link many addresses guessed at: %d", code)
	}
	anon.must("POST", "/api/send/"+other+"/open", openSendReq{Auth: pw}, nil)
}

// The secret links of a disabled user do not work.
func TestSecretLinkOfDisabledUser(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	id := newLinkID()
	bob.must("POST", "/api/sends", createSendReq{ID: id, Data: b64Encode(sealedBlob(100)), MaxViews: 3, Hours: 1}, nil)
	u, _ := e.st.UserByEmail(ctx, bob.email)
	disable := func(v bool) {
		if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET disabled=$2 WHERE id=$1`, u.ID, v); err != nil {
			t.Fatal(err)
		}
	}
	anon := e.client()
	disable(true)
	if code, _ := anon.do("GET", "/api/send/"+id, nil, nil); code != http.StatusGone {
		t.Fatalf("state: %d", code)
	}
	if code, _ := anon.do("POST", "/api/send/"+id+"/open", openSendReq{}, nil); code != http.StatusGone {
		t.Fatalf("opened: %d", code)
	}
	disable(false)
	anon.must("POST", "/api/send/"+id+"/open", openSendReq{}, nil)
}

// Deleting a file of a shared vault is in the audit log, of a personal one not.
func TestFileDeleteAudit(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	vid, vkey := admin.newShared("Team")
	pv := admin.personal()
	del := func(vault string, data string) string {
		it, f := newUUID(), newUUID()
		if data == "" {
			sealed, _ := vaultcrypto.Seal(vkey, []byte(`{"name":"x"}`), vaultcrypto.AADItem(vault, it))
			data = sealed
		}
		admin.must("PUT", "/api/items/"+it, putItemReq{VaultID: vault, Data: data}, nil)
		if code, out := admin.raw("PUT", "/api/items/"+it+"/files/"+f, sealedBlob(100)); code != http.StatusOK {
			t.Fatalf("file: %d %s", code, out)
		}
		admin.must("DELETE", "/api/files/"+f+"?item="+it, nil, nil)
		return f
	}
	shared := del(vid, "")
	del(pv, admin.sealItem(pv, newUUID(), map[string]any{"name": "x"}))
	list, err := e.st.AuditEntries(t.Context(), store.AuditFilter{Query: "file.delete", Limit: 5})
	if err != nil || len(list) != 1 || !strings.Contains(list[0].Detail, shared) {
		t.Fatalf("audit: %+v %v", list, err)
	}
}

// Requests that send e-mails are limited, and emergency access is approved
// or rejected only once per request.
func TestRequestMailLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bobID, pub := admin.directoryKey(bob.email)
	sealed, _ := vaultcrypto.SealTo(pub, admin.keys.account, "x")
	admin.must("POST", "/api/emergency", addEmergencyReq{factorReq: admin.proof(admin.code()), GranteeID: bobID, SealedKey: sealed, WaitDays: 2}, nil)
	var l struct {
		Contacts []store.Emergency `json:"contacts"`
	}
	admin.must("GET", "/api/emergency", nil, &l)
	act := func(c *client, what string) int {
		code, _ := c.do("POST", fmt.Sprintf("/api/emergency/%d/%s", l.Contacts[0].ID, what), nil, nil)
		return code
	}
	if code := act(admin, "reject"); code != http.StatusNotFound {
		t.Fatalf("rejected without a request: %d", code)
	}
	for i := range maxRequestMails {
		if a, b := act(bob, "request"), act(admin, "reject"); a != http.StatusOK || b != http.StatusOK {
			t.Fatalf("round %d: %d %d", i, a, b)
		}
	}
	if code := act(bob, "request"); code != http.StatusTooManyRequests {
		t.Fatalf("one request more: %d", code)
	}
	// refused requests send no mail and do not count; requests for access
	// have a limit of their own
	adminID, _ := bob.directoryKey(admin.email)
	q := store.NewAccessRequest{AskedID: adminID, Rights: "view", Hours: 1, Reason: "why\n\nBcc: all"}
	bad := q
	bad.Reason = ""
	for range maxRequestMails + 1 {
		if code, _ := bob.do("POST", "/api/requests", bad, nil); code == http.StatusTooManyRequests || code < 400 {
			t.Fatalf("a request without a reason: %d", code)
		}
	}
	bob.must("POST", "/api/requests", q, nil)
	bobUser, _ := e.st.UserByEmail(t.Context(), bob.email)
	for e.srv.requestMails.allow(bobUser.ID, e.srv.now(), maxRequestMails) {
	}
	if code, _ := bob.do("POST", "/api/requests", bad, nil); code != http.StatusTooManyRequests {
		t.Fatalf("a request for access beyond the limit: %d", code)
	}
	e.clock = e.clock.Add(time.Hour + time.Minute)
	bob.login()
	admin.login()
	var reqs []store.AccessRequest
	admin.must("GET", "/api/requests", nil, &reqs)
	if len(reqs) != 1 || reqs[0].Reason != "why Bcc: all" {
		t.Fatalf("requests: %+v", reqs)
	}
	if act(bob, "request") != http.StatusOK || act(admin, "approve") != http.StatusOK || act(admin, "approve") != http.StatusNotFound {
		t.Fatal("approved twice, or not at all")
	}
}

// The groups of the identity provider are set only once the master
// password was right too.
func TestSSOGroupsAfterPassword(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bob, _ := e.st.UserByEmail(ctx, "bob@example.com")
	gid, err := e.st.SaveGroup(ctx, 0, "Ops", "")
	if err != nil {
		t.Fatal(err)
	}
	c := SSOSettings{Protocol: "oidc", SyncGroups: true}
	if err := e.st.SetSetting(ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	members := func() int {
		g, _ := e.st.Group(ctx, gid)
		return len(g.Members)
	}
	w := httptest.NewRecorder()
	e.srv.ssoDone(w, httptest.NewRequest("GET", "/x", nil), c, bob.Email, "", []string{"Ops"}, false)
	if members() != 0 {
		t.Fatal("in the group before the master password")
	}
	// another browser, without the confirmation
	if msg := e.srv.directoryCheck(httptest.NewRequest("POST", "/api/login", nil), bob, true); msg != "" || members() != 0 {
		t.Fatalf("another browser: %q, %d members", msg, members())
	}
	if msg := e.srv.directoryCheck(confirmedRequest(w), bob, true); msg != "" || members() != 1 {
		t.Fatalf("after the master password: %q, %d members", msg, members())
	}
	// an older confirmation does not bring its groups back
	confirm := func(groups []string) *http.Request {
		w := httptest.NewRecorder()
		e.srv.ssoDone(w, httptest.NewRequest("GET", "/x", nil), c, bob.Email, "", groups, false)
		e.clock = e.clock.Add(time.Second)
		return confirmedRequest(w)
	}
	older, newer := confirm([]string{"Ops"}), confirm(nil)
	if e.srv.directoryCheck(newer, bob, true) != "" || members() != 0 {
		t.Fatalf("the newer confirmation: %d members", members())
	}
	if e.srv.directoryCheck(older, bob, true) != "" || members() != 0 {
		t.Fatalf("the older confirmation: %d members", members())
	}
}

// The contact reads the files of the personal vault, and only while the
// access is open.
func TestEmergencyFiles(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	pv := admin.personal()
	vid, vkey := admin.newShared("Team")
	put := func(vault string, key []byte) (item, file string, blob []byte) {
		item, file, blob = newUUID(), newUUID(), sealedBlob(120)
		sealed, _ := vaultcrypto.Seal(key, []byte(`{"name":"x"}`), vaultcrypto.AADItem(vault, item))
		admin.must("PUT", "/api/items/"+item, putItemReq{VaultID: vault, Data: sealed}, nil)
		if code, out := admin.raw("PUT", "/api/items/"+item+"/files/"+file, blob); code != http.StatusOK {
			t.Fatalf("file: %d %s", code, out)
		}
		return
	}
	item, mine, blob := put(pv, vkey)
	_, team, _ := put(vid, vkey)
	bobID, pub := admin.directoryKey(bob.email)
	sealed, _ := vaultcrypto.SealTo(pub, vkey, "x")
	admin.must("POST", "/api/emergency", addEmergencyReq{factorReq: admin.proof(admin.code()), GranteeID: bobID, SealedKey: sealed, WaitDays: 2, KeyKind: store.EmergencyKeyVault}, nil)
	var l struct {
		Contacts []store.Emergency `json:"contacts"`
	}
	admin.must("GET", "/api/emergency", nil, &l)
	base := fmt.Sprintf("/api/emergency/%d/", l.Contacts[0].ID)
	want := func(file string, code int) []byte {
		t.Helper()
		got, out := bob.raw("GET", base+"files/"+file, nil)
		if got != code {
			t.Fatalf("file %s: %d, want %d", file, got, code)
		}
		return out
	}
	want(mine, http.StatusForbidden)
	bob.must("POST", base+"request", nil, nil)
	want(mine, http.StatusForbidden)
	admin.must("POST", base+"approve", nil, nil)
	if !bytes.Equal(want(mine, http.StatusOK), blob) {
		t.Fatal("another file")
	}
	want(team, http.StatusNotFound)
	want("x", http.StatusNotFound)
	admin.must("POST", "/api/items/"+item+"/trash", nil, nil)
	want(mine, http.StatusNotFound)
	admin.must("POST", base+"reject", nil, nil)
	want(mine, http.StatusForbidden)
}
