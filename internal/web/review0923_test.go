package web

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// The findings of the reviews of 2026-12-30 and 2027-01-01.

func (c *client) cookieHeader() string {
	u, _ := url.Parse(c.e.ts.URL)
	var p []string
	for _, k := range c.hc.Jar.Cookies(u) {
		p = append(p, k.Name+"="+k.Value)
	}
	return strings.Join(p, "; ")
}

// countFS counts the reads of names that do not exist.
type countFS struct {
	fstest.MapFS
	opened map[string]int
}

func (c countFS) ReadFile(name string) ([]byte, error) {
	c.opened[name]++
	return c.MapFS.ReadFile(name)
}

// The compressed files are kept, other names are not.
func TestStaticGzipKeepsOnlyFiles(t *testing.T) {
	files := countFS{fstest.MapFS{"a.js": {Data: []byte(strings.Repeat("x ", 2000))}, "small.js": {Data: []byte("x")}}, map[string]int{}}
	h := gzipStatic(files, http.NotFoundHandler())
	for range 3 {
		for _, n := range []string{"a.js", "small.js", "none.js"} {
			r := httptest.NewRequest("GET", "/"+n, nil)
			r.Header.Set("Accept-Encoding", "gzip")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if (w.Header().Get("Content-Encoding") == "gzip") != (n == "a.js") {
				t.Errorf("%s: %v", n, w.Header())
			}
		}
	}
	if files.opened["a.js"] != 1 || files.opened["small.js"] != 1 || files.opened["none.js"] != 3 {
		t.Fatalf("read: %v", files.opened)
	}
}

// S1: an administrator who does not read the answer keeps nobody waiting.
func TestTurnEndsBeforeTheAnswer(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	eve := e.inviteAdmin(admin, "eve@example.com", "Eve-Master-Password-123")
	u, _ := e.st.UserByEmail(t.Context(), "eve@example.com")
	// what the page shows again is not sent before the turn is over
	wrote := make(chan int, 1)
	w := &probeWriter{ResponseWriter: httptest.NewRecorder(), write: func() { wrote <- len(e.srv.adminTurn) }}
	e.srv.adminChange(func(w http.ResponseWriter, r *http.Request) {
		if len(e.srv.adminTurn) != 1 {
			t.Error("no turn")
		}
		w.Header().Set("X-Test", "1")
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, strings.Repeat("junk ", 10000))
	})(w, adminRequest(t, e, eve, "/settings/api", ""))
	rec := w.ResponseWriter.(*httptest.ResponseRecorder)
	if n := <-wrote; n != 0 || rec.Code != http.StatusTeapot || rec.Body.Len() != 50000 || rec.Header().Get("X-Test") != "1" {
		t.Fatalf("turn taken %d, answer %d %d", n, rec.Code, rec.Body.Len())
	}
	// and a form that is too large is not read at all
	if code, _ := eve.form("/settings/api", url.Values{"name": {"x"}, "days": {"90"}, "addrs": {strings.Repeat("junk ", 300000)}}); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("large form: %d", code)
	}
	if code, _ := admin.form(fmt.Sprintf("/users/%d", u.ID), url.Values{"role": {"user"}, "display_name": {"Eve"}}); code != http.StatusSeeOther {
		t.Fatalf("demotion: %d", code)
	}
}

type probeWriter struct {
	http.ResponseWriter
	write func()
}

func (s *probeWriter) Write(b []byte) (int, error) { s.write(); return s.ResponseWriter.Write(b) }

func adminRequest(t *testing.T, e *env, c *client, path, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, e.ts.URL+path, strings.NewReader(body))
	r.RequestURI = ""
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Cookie", c.cookieHeader())
	return r
}

// A form that cannot be read is refused, not taken as an empty one.
func TestBrokenFormRefused(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	admin.form("/settings/policy", policyForm(url.Values{"trash_days": {"11"}}))
	req, _ := http.NewRequest(http.MethodPost, e.ts.URL+"/settings/policy", strings.NewReader("trash_days=12&x=%zz"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", e.ts.URL)
	resp, err := admin.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || e.srv.policy(t.Context()).TrashDays != 11 {
		t.Fatalf("%d, trash %d", resp.StatusCode, e.srv.policy(t.Context()).TrashDays)
	}
}

// S1: an approval whose turn did not come waits again.
func TestApprovalWithoutTurnWaitsAgain(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.fourEyes()
	admin.form("/settings/policy", policyForm(url.Values{"four_eyes": {"1"}, "trash_days": {"11"}}))
	ap := lastApproval(t, e)
	e.srv.turnWait = 200 * time.Millisecond
	e.srv.adminTurn <- struct{}{}
	approve := fmt.Sprintf("/approvals/%d/approve", ap.ID)
	second.form(approve, nil)
	if a := lastApproval(t, e); a.Status != "pending" || a.DecidedBy != "" || a.DecidedAt != nil || a.Result != "" {
		t.Fatalf("%+v", a)
	}
	<-e.srv.adminTurn
	// still not by the one who asked
	admin.form(approve, nil)
	if e.srv.policy(t.Context()).TrashDays == 11 {
		t.Fatal("approved by the requester")
	}
	second.form(approve, nil)
	if a := lastApproval(t, e); a.Status != "approved" || e.srv.policy(t.Context()).TrashDays != 11 {
		t.Fatalf("%+v", a)
	}
	if err := e.st.ReopenApproval(t.Context(), ap.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a finished one waits again: %v", err)
	}
}

// S2: an open session alone adds no emergency contact; the owner hears of it.
func TestEmergencyContactNeedsProof(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-123")
	e.inviteUser(admin, "mal@example.com", "Mal-Master-Password-123")
	if err := e.st.SetSetting(t.Context(), settingEmail, EmailSettings{Enabled: true, Host: "mail", Port: 587, Security: "starttls", From: "pz@example.com"}); err != nil {
		t.Fatal(err)
	}
	mails := make(chan string, 20)
	e.srv.MailSender = func(to []string, subject, body string) error {
		mails <- strings.Join(to, ",") + "\n" + subject + "\n" + body
		return nil
	}
	mid, _ := bob.directoryKey("mal@example.com")
	raw := make([]byte, 32+1+12+16+32)
	raw[32] = 1
	q := addEmergencyReq{GranteeID: mid, SealedKey: b64Encode(raw), KeyKind: store.EmergencyKeyVault}
	add := func(f factorReq) int {
		q.factorReq = f
		code, _ := bob.do("POST", "/api/emergency", q, nil)
		return code
	}
	good := bob.proof(bob.code())
	for name, f := range map[string]factorReq{"session alone": {}, "password alone": {CurrentAuth: good.CurrentAuth}, "code alone": {Code: good.Code},
		"wrong password": {CurrentAuth: b64Encode(make([]byte, 32)), Code: good.Code}, "wrong code": {CurrentAuth: good.CurrentAuth, Code: "000000"}} {
		if code := add(f); code != http.StatusForbidden && code != http.StatusConflict {
			t.Errorf("%s: %d", name, code)
		}
	}
	var l struct{ Contacts []store.Emergency }
	bob.must("GET", "/api/emergency", nil, &l)
	if len(l.Contacts) != 0 {
		t.Fatalf("added: %+v", l.Contacts)
	}
	if code := add(bob.proof(bob.code())); code != http.StatusOK {
		t.Fatalf("with proof: %d", code)
	}
	wait := func(want ...string) {
		t.Helper()
		select {
		case m := <-mails:
			for _, x := range append(want, "bob@example.com\n") {
				if !strings.Contains(m, x) {
					t.Errorf("no %q in %s", x, m)
				}
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no mail")
		}
	}
	wait("mal@example.com", "0 days")
	nk, _ := json.Marshal(bob.newKeys("Bob-New-Password-1234"))
	m := map[string]any{}
	_ = json.Unmarshal(nk, &m)
	m["current_auth"] = good.CurrentAuth
	bob.must("POST", "/api/account/password", m, nil)
	wait("Emergency contacts stay")
}

// S3: a request that was on its way when its account was disabled saves nothing.
func TestDisabledSavesNothing(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-123")
	vid, key := admin.newShared("Team")
	bobID := admin.share(vid, key, "bob@example.com", "edit")
	bob.vaults[vid] = key
	old, id := newUUID(), newUUID()
	bob.must("PUT", "/api/items/"+old, putItemReq{VaultID: vid, Data: bob.sealItem(vid, old, map[string]any{"name": "old"})}, nil)
	b, _ := json.Marshal(putItemReq{VaultID: vid, Data: bob.sealItem(vid, id, map[string]any{"name": "late"})})
	addr := strings.TrimPrefix(e.ts.URL, "http://")
	late := func(method, path, ctype string, body []byte) (send func() int) {
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		fmt.Fprintf(conn, "%s %s HTTP/1.1\r\nHost: %s\r\nOrigin: %s\r\nCookie: %s\r\nX-PassZit-Items: 2\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", method, path, addr, e.ts.URL, bob.cookieHeader(), ctype, len(body), body[:10])
		return func() int {
			_, _ = conn.Write(body[10:])
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			return resp.StatusCode
		}
	}
	file := make([]byte, 100)
	file[0] = 1
	sends := []func() int{
		late("PUT", "/api/items/"+id, "application/json", b),
		late("POST", "/api/items", "application/json", []byte(`{"items":[{"id":"`+newUUID()+`",`+string(b[1:])+`]}`)),
		late("PUT", "/api/items/"+old+"/files/"+newUUID(), "application/octet-stream", file),
	}
	time.Sleep(500 * time.Millisecond) // the server knows who they are from
	if code, _ := admin.form(fmt.Sprintf("/users/%d", bobID), url.Values{"role": {"user"}, "disabled": {"1"}, "display_name": {"Bob"}}); code != http.StatusSeeOther {
		t.Fatalf("disable: %d", code)
	}
	for i, send := range sends {
		if code := send(); code < 400 || code >= 500 {
			t.Errorf("late write %d: %d", i, code)
		}
	}
	if l := admin.sync(0).Items; len(l) != 1 {
		t.Fatalf("items %+v", l)
	}
	if n, _ := e.st.StorageUsed(t.Context(), bobID); n != 0 {
		t.Fatalf("files: %d bytes", n)
	}
}

// S4: a group is saved with its members or not at all.
func TestGroupSavedWhole(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-123")
	u, _ := e.st.UserByEmail(ctx, bob.email)
	gid, err := e.st.SaveGroup(ctx, 0, "ops", "first")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.SaveGroup(ctx, 0, "taken", ""); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetGroupMembers(ctx, gid, []int64{u.ID}); err != nil {
		t.Fatal(err)
	}
	same := func(what string) {
		t.Helper()
		g, err := e.st.Group(ctx, gid)
		if err != nil || g.Name != "ops" || g.Description != "first" || len(g.Members) != 1 {
			t.Fatalf("%s: %+v %v", what, g, err)
		}
	}
	// decided for other members
	if _, _, err := e.st.ChangeGroup(ctx, gid, store.GroupText{Name: "new"}, nil, []int64{}); !errors.Is(err, store.ErrStale) {
		t.Fatal(err)
	}
	same("stale")
	admin.form(fmt.Sprintf("/groups/%d", gid), url.Values{"name": {"taken"}})
	same("taken name")
	admin.form(fmt.Sprintf("/groups/%d", gid), url.Values{"name": {"  "}})
	same("no name")
	admin.form(fmt.Sprintf("/groups/%d", gid), url.Values{"name": {"new"}, "description": {"d"}})
	if g, _ := e.st.Group(ctx, gid); g.Name != "new" || g.Description != "d" || len(g.Members) != 0 {
		t.Fatalf("saved: %+v", g)
	}
}

// S5: the result of a backup leaves the settings alone.
func TestBackupResultApart(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	e.setupAdmin()
	e.srv.DataDir = t.TempDir()
	b, _ := e.srv.backupSettings(ctx)
	b.Hour = 5
	b.LastFile, b.LastSize = "old", 7 // from before 0.9.23
	if err := e.st.SetSetting(ctx, settingBackup, b); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.srv.backupSettings(ctx); got.LastFile != "old" {
		t.Fatalf("former result: %+v", got)
	}
	e.srv.runBackup(ctx, "system") // no passphrase: it fails
	var raw BackupSettings
	if err := e.st.GetSetting(ctx, settingBackup, &raw); err != nil || raw.LastError != "" || !raw.LastRun.IsZero() || raw.Hour != 5 {
		t.Fatalf("written into the settings: %+v %v", raw, err)
	}
	// saved by an administrator with what was there before
	raw.Passphrase = e.st.SealSecret(sealBackupKey, "a-good-passphrase")
	if err := e.st.SetSetting(ctx, settingBackup, raw); err != nil {
		t.Fatal(err)
	}
	if got, _ := e.srv.backupSettings(ctx); got.LastError == "" || got.LastFile != "old" || got.LastSize != 7 {
		t.Fatalf("result: %+v", got)
	}
	e.srv.runBackup(ctx, "system")
	if got, _ := e.srv.backupSettings(ctx); got.LastError != "" || !got.LastOK || got.LastFile == "old" || got.Hour != 5 || got.Passphrase != raw.Passphrase {
		t.Fatalf("after a good one: %+v", got)
	}
}
