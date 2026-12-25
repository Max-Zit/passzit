package main

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// twoLogins makes the item of s a device with a web console (the main
// sign-in) and SSH accounts that rotate.
func (s *fakeServer) twoLogins(dev *fakeDevice, users ...string) {
	host, port, _ := net.SplitHostPort(dev.addr)
	var logins []any
	for _, u := range users {
		logins = append(logins, map[string]any{"id": "id-" + u, "username": u, "password": "Old-Pass-1", "totp": "", "urls": []any{}, "later": "kept " + u,
			"connect": map[string]any{"tool": "ssh", "host": host, "port": port}, "rotation": map[string]any{"method": "linux", "days": 30.0}})
	}
	s.data = map[string]any{"type": "login", "name": "Backup", "passwordChanged": "2026-01-01T00:00:00Z",
		"login":  map[string]any{"username": "admin", "password": "Web-Pass-1", "urls": []any{"https://10.0.0.1:8443"}},
		"logins": logins}
}

func (s *fakeServer) entry(i int) map[string]any { return s.list("logins")[i].(map[string]any) }

func output(t *testing.T, f func() error) (out, errOut string, err error) {
	t.Helper()
	var got [2]string
	old := [2]*os.File{os.Stdout, os.Stderr}
	var w [2]*os.File
	done := make(chan struct{}, 2)
	for i := range w {
		r, wr, perr := os.Pipe()
		if perr != nil {
			t.Fatal(perr)
		}
		w[i] = wr
		go func() { b, _ := io.ReadAll(r); got[i] = string(b); done <- struct{}{} }()
	}
	os.Stdout, os.Stderr = w[0], w[1]
	err = f()
	os.Stdout, os.Stderr = old[0], old[1]
	_ = w[0].Close()
	_ = w[1].Close()
	<-done
	<-done
	return got[0], got[1], err
}

// The password of a further sign-in changes on the device and in its own
// entry; the main one and the other entries stay as they are.
func TestRotateFurtherSignIn(t *testing.T) {
	dev := startDevice(t, "bzadmin", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "bzadmin", "other")
	main, other := s.data["login"], s.entry(1)
	delete(other, "rotation")
	out, _, err := output(t, func() error { return cmdRotate([]string{"--due"}) })
	if err != nil || !strings.Contains(out, "changed: Backup (ssh:bzadmin@"+dev.addr+")") {
		t.Fatalf("%q %v", out, err)
	}
	e := s.entry(0)
	h, _ := e["history"].([]any)
	if e["password"] != dev.password() || dev.password() == "Old-Pass-1" || len(h) != 1 || h[0].(map[string]any)["password"] != "Old-Pass-1" ||
		e["later"] != "kept bzadmin" || e["rotation"].(map[string]any)["last"] == nil || e["passwordChanged"] == nil {
		t.Fatalf("entry: %v", e)
	}
	if !reflect.DeepEqual(s.data["login"], main) || !reflect.DeepEqual(s.entry(1), other) || s.data["history"] != nil || s.data["connect"] != nil || s.data["rotation"] != nil ||
		s.data["passwordChanged"] != "2026-01-01T00:00:00Z" || len(s.list("fields")) != 0 {
		t.Fatalf("something else changed: %v", s.data)
	}
	if out, _, err := output(t, func() error { return cmdRotate([]string{"--due"}) }); err != nil || out != "" {
		t.Fatalf("again: %q %v", out, err)
	}
}

// A save that meets a newer item keeps what the others changed in it; a
// sign-in that is gone stops the change before the device is touched, and
// one whose device answers no more leaves its password in a named field.
func TestRotateSignInConflicts(t *testing.T) {
	dev := startDevice(t, "bzadmin", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "bzadmin", "other")
	s.put = func(n int, w http.ResponseWriter) bool {
		if n == 2 { // the web password and another entry change meanwhile
			s.data["login"].(map[string]any)["password"] = "Web-Pass-2"
			s.entry(1)["password"] = "Other-Pass-2"
			s.revision++
		}
		return false
	}
	if err := cmdRotate([]string{"--login", "bzadmin", "Backup"}); err != nil {
		t.Fatal(err)
	}
	if s.password() != "Web-Pass-2" || s.entry(1)["password"] != "Other-Pass-2" || s.entry(0)["password"] != dev.password() || len(s.list("fields")) != 0 {
		t.Fatalf("%v", s.data)
	}

	// neither password works afterwards
	dev = startDevice(t, "bzadmin", "Old-Pass-1")
	dev.after = "other"
	s.put = nil
	s.twoLogins(dev, "bzadmin")
	if err := cmdRotate([]string{"Backup"}); err == nil {
		t.Fatal("no error")
	}
	f := s.list("fields")
	if len(f) != 1 || !strings.HasPrefix(f[0].(map[string]any)["name"].(string), unconfirmedField+" ssh:bzadmin@") || s.entry(0)["password"] != "Old-Pass-1" {
		t.Fatalf("fields %v", f)
	}

	// removed between reading the list and the change
	dev = startDevice(t, "bzadmin", "Old-Pass-1")
	s.twoLogins(dev, "bzadmin", "other")
	it, err := latestItem(s.c, s.k, testItem)
	if err != nil {
		t.Fatal(err)
	}
	one, _ := it.signIn("id-bzadmin")
	s.data["logins"] = s.list("logins")[1:]
	puts := s.puts
	if _, err := latestSignIn(s.c, s.k, one); !errors.Is(err, errSignInGone) {
		t.Fatal(err)
	}
	if err := cmdRotate([]string{"Backup", "--login", "bzadmin"}); err == nil || s.puts != puts || dev.password() != "Old-Pass-1" {
		t.Fatalf("%v, %d saves", err, s.puts-puts)
	}
}

// With several rotating sign-ins the user says which one; the web console
// with the same user name does not stand in the way.
func TestRotateWhichSignIn(t *testing.T) {
	dev := startDevice(t, "root", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "admin", "root")
	s.entry(1)["connect"].(map[string]any)["tool"] = "winscp" // its port is the SSH port too
	if err := cmdRotate([]string{"Backup"}); err == nil || !strings.Contains(err.Error(), "ssh:admin@"+dev.addr+", winscp:root@"+dev.addr) {
		t.Fatal(err)
	}
	if out, _, err := output(t, func() error { return cmdRotate([]string{"--dry-run", "--login=ADMIN", "Backup"}) }); err != nil || !strings.Contains(out, "ssh:admin@") || strings.Contains(out, "root") {
		t.Fatalf("%q %v", out, err)
	}
	if err := cmdRotate([]string{"--login", "nobody", "Backup"}); err == nil || !strings.Contains(err.Error(), "web:admin@10.0.0.1") {
		t.Fatal(err)
	}
	if err := cmdRotate([]string{"--due", "--login", "root"}); err == nil {
		t.Fatal("--due with --login")
	}
	if err := cmdRotate([]string{"Backup", "--login"}); err == nil {
		t.Fatal("--login without a name")
	}
	if s.puts != 0 {
		t.Fatal("something was saved")
	}
	if err := cmdRotate([]string{"Backup", "--login", "root"}); err != nil || s.entry(1)["password"] != dev.password() || s.entry(0)["password"] != "Old-Pass-1" {
		t.Fatalf("%v %v", err, s.data)
	}
}

func TestGetAndListSignIns(t *testing.T) {
	dev := startDevice(t, "x", "x")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "bzadmin", "Admin")
	s.entry(1)["password"] = "Ssh-Admin-1"
	get := func(args ...string) (string, string, error) {
		return output(t, func() error { return cmdGet(args) })
	}
	out, hint, err := get("password", "Backup")
	if err != nil || out != "Web-Pass-1\n" || !strings.Contains(hint, "web:admin@10.0.0.1") || !strings.Contains(hint, "ssh:bzadmin@127.0.0.1") {
		t.Fatalf("main: %q %q %v", out, hint, err)
	}
	for _, c := range []struct{ login, want string }{{"BZadmin", "Old-Pass-1"}, {"ssh:admin", "Ssh-Admin-1"}, {"web:admin", "Web-Pass-1"}, {"admin@127.0.0.1", "Ssh-Admin-1"}, {"web:admin@10.0.0.1", "Web-Pass-1"}} {
		if out, hint, err := get("password", "Backup", "--login", c.login); err != nil || out != c.want+"\n" || hint != "" {
			t.Fatalf("%s: %q %q %v", c.login, out, hint, err)
		}
	}
	if out, _, err := get("password", "Backup", "--login", "admin"); err == nil || out != "" || !strings.Contains(err.Error(), "several sign-ins") {
		t.Fatalf("ambiguous: %q %v", out, err)
	}
	if out, _, err := get("url", "Backup", "--login=bzadmin"); err != nil || out != "ssh 127.0.0.1\n" {
		t.Fatalf("url: %q %v", out, err)
	}
	if _, hint, err := get("notes", "Backup"); err != nil || hint != "" {
		t.Fatalf("notes: %q %v", hint, err)
	}
	// one item, found by any of its sign-ins, with a line for each
	for _, q := range []string{"bzadmin", "127.0.0.1", "8443", "backup"} {
		out, _, err := output(t, func() error { return cmdList([]string{q}) })
		if l := strings.Split(strings.TrimSpace(out), "\n"); err != nil || len(l) != 3 || !strings.HasPrefix(l[2], shortID(testItem)) {
			t.Fatalf("list %s: %q %v", q, out, err)
		}
		if out, _, err := get("username", q); err != nil || out != "admin\n" {
			t.Fatalf("get %s: %q %v", q, out, err)
		}
	}
	// an empty main sign-in does not count
	s.data["login"] = map[string]any{"username": "", "password": "", "urls": []any{}}
	if out, _, err := get("password", "Backup"); err != nil || out != "Old-Pass-1\n" {
		t.Fatalf("empty main: %q %v", out, err)
	}
}

// Entries without a good id get one from their place, like in the web vault.
func TestSignInShapes(t *testing.T) {
	var d map[string]any
	if err := json.Unmarshal([]byte(`{"type":"login","login":"text","logins":[7,{"username":"a"},{"id":"ok","username":3},{"id":"ok","username":"c"},{"id":"a#b"},null,{"id":"n4"},{}]}`), &d); err != nil {
		t.Fatal(err)
	}
	ids, _ := furtherSignIns(d)
	if got := strings.Join(ids, " "); got != "n0 ok n2 n3 n4 n5" {
		t.Fatal(got)
	}
	if v := signInView(d, "ok"); (rawItem{Data: v}).str("login", "username") != "3" {
		t.Fatalf("%v", v)
	}
	if signInView(d, "gone") != nil {
		t.Fatal("a sign-in that is not there")
	}
	d["type"] = "note"
	if ids, _ := furtherSignIns(d); ids != nil {
		t.Fatal("a note has no sign-ins")
	}
}

func FuzzSignIns(f *testing.F) {
	f.Add([]byte(`{"type":"login","name":"x","login":{"username":"a","urls":["u"]},"logins":[{"id":"b","username":"b","urls":"no","connect":{"tool":"ssh","host":"h","port":1},"rotation":{"method":"linux"},"history":3},{"id":"b"},null,[]],"fields":[{"name":"f"}]}`))
	f.Add([]byte(`{"type":"login","logins":{"a":1}}`))
	f.Add([]byte(`{"type":"login","login":[],"logins":[{"connect":[],"rotation":[],"urls":[[]]}],"fields":7}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var d map[string]any
		if json.Unmarshal(b, &d) != nil || d == nil {
			return
		}
		before, _ := json.Marshal(d)
		all := rawItem{Data: d}.signIns()
		if len(all) == 0 {
			t.Fatal("an item without a sign-in")
		}
		for _, s := range all {
			_, _, _, _ = s.label(), s.ref(), s.due(time.Now()), s.rotation()
			_, _ = s.device()
			if s.Sign != "" {
				foldSignIn(d, s.Sign, signInView(d, s.Sign))
			}
		}
		// taking a sign-in out and putting it back changes nothing
		if after, _ := json.Marshal(d); string(after) != string(before) {
			t.Fatalf("%s\n%s", before, after)
		}
		var it item
		it.readSignIns(b)
		_ = it.matches("x")
		_, _ = chooseSignIn(it, "notes", "")
	})
}

// Without ids a sign-in is known by its place only. When the list changes
// while the device gets the new password, no other sign-in takes it: it
// stays in the hidden field, and the message says so.
func TestRotateListMoves(t *testing.T) {
	setup := func(t *testing.T) (*fakeDevice, *fakeServer) {
		dev := startDevice(t, "b", "Old-Pass-1")
		s := startServer(t, "personal", dev)
		s.twoLogins(dev, "a", "b", "c")
		for i := range 3 {
			delete(s.entry(i), "id")
		}
		return dev, s
	}
	t.Run("one before it is removed", func(t *testing.T) {
		dev, s := setup(t)
		s.put = func(n int, w http.ResponseWriter) bool {
			if n == 2 {
				s.data["logins"] = s.list("logins")[1:]
				s.revision++
			}
			return false
		}
		if err := cmdRotate([]string{"Backup", "--login", "b"}); err == nil || dev.password() == "Old-Pass-1" {
			t.Fatalf("%v, device %q", err, dev.password())
		}
		f := s.list("fields")
		if len(f) != 1 || f[0].(map[string]any)["value"] != dev.password() || s.entry(0)["password"] != "Old-Pass-1" || s.entry(1)["password"] != "Old-Pass-1" {
			t.Fatalf("%v", s.data)
		}
	})
	t.Run("the main one is exchanged", func(t *testing.T) {
		dev := startDevice(t, "root", "Old-Pass-1")
		s := startServer(t, "personal", dev)
		main := s.data
		s.twoLogins(dev, "other")
		s.data["login"], s.data["connect"], s.data["rotation"] = main["login"], main["connect"], main["rotation"]
		s.put = func(n int, w http.ResponseWriter) bool {
			if n == 2 { // the same password, another account
				s.data["login"].(map[string]any)["username"], s.entry(0)["username"] = "other", "root"
				s.revision++
			}
			return false
		}
		_, msg, err := output(t, func() error { return cmdRotate([]string{"Backup", "--login", "root"}) })
		f := s.list("fields")
		if err == nil || !strings.Contains(msg, "the device has the NEW password") || !strings.Contains(msg, "hidden field") || strings.Contains(msg, dev.password()) ||
			len(f) != 1 || f[0].(map[string]any)["value"] != dev.password() || s.password() != "Old-Pass-1" || s.entry(0)["password"] != "Old-Pass-1" {
			t.Fatalf("%v %q %v", err, msg, s.data)
		}
		// without the field the message is the only copy
		dev.pw = "Old-Pass-1"
		s.data["login"].(map[string]any)["username"], s.entry(0)["username"] = "root", "other"
		s.data["fields"], s.puts = nil, 0
		s.put = func(n int, w http.ResponseWriter) bool {
			if n == 2 {
				s.data["login"].(map[string]any)["username"], s.data["fields"] = "other", nil
				s.revision++
			}
			return false
		}
		if _, msg, err := output(t, func() error { return cmdRotate([]string{"Backup", "--login", "root"}) }); err == nil || !strings.Contains(msg, dev.password()) {
			t.Fatalf("lost: %v %q", err, msg)
		}
	})
	t.Run("replaced during the question", func(t *testing.T) {
		dev := startDevice(t, "root", "Old-Pass-1")
		s := startServer(t, "shared", dev)
		answer(t, true, "yes\n")
		reads := 0
		s.synced = func() {
			if reads++; reads == 2 { // after the user said yes to 127.0.0.1
				s.data["connect"].(map[string]any)["host"] = "localhost"
				s.revision++
			}
		}
		if err := cmdRotate([]string{"Switch"}); err == nil || s.puts != 0 || dev.password() != "Old-Pass-1" {
			t.Fatalf("%v, %d saves, device %q", err, s.puts, dev.password())
		}
	})
}

// A device merged from two items has one account twice: both get the new
// password, in one save. Another account, and the same one behind another
// SSH port, do not.
func TestRotateSameAccountTwice(t *testing.T) {
	dev := startDevice(t, "root", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "root", "root", "root", "root")
	s.entry(1)["id"], s.entry(1)["connect"].(map[string]any)["tool"] = "scp", "winscp"
	s.entry(2)["id"], s.entry(2)["connect"].(map[string]any)["port"] = "nat", 2201.0
	s.entry(3)["id"], s.entry(3)["password"] = "pw", "Another-1"
	for _, i := range []int{2, 3} {
		delete(s.entry(i), "rotation")
	}
	out, errOut, err := output(t, func() error { return cmdRotate([]string{"--due"}) })
	if err != nil || strings.Count(out, "changed: Backup") != 2 && !strings.Contains(out, "already changed: ") {
		t.Fatalf("%q %q %v", out, errOut, err)
	}
	for i := range 2 {
		if h, _ := s.entry(i)["history"].([]any); s.entry(i)["password"] != dev.password() || len(h) != 1 || s.entry(i)["passwordChanged"] == nil {
			t.Fatalf("entry %d: %v", i, s.entry(i))
		}
	}
	if s.entry(2)["password"] != "Old-Pass-1" || s.entry(3)["password"] != "Another-1" || s.puts != 2 || s.password() != "Web-Pass-1" {
		t.Fatalf("%d saves: %v", s.puts, s.data)
	}
}

func TestSameAccountPorts(t *testing.T) {
	at := func(tool, host string, port any) map[string]any {
		return map[string]any{"username": "adm", "password": "old", "connect": map[string]any{"tool": tool, "host": host, "port": port}}
	}
	list := []any{at("rdp", "SRV", 0.0), at("rdp", "srv", 3390.0), at("ssh", "srv", 22.0), at("winscp", "srv", 0.0), at("ssh", "srv2", 0.0), map[string]any{"username": "adm", "password": "old", "urls": []any{"https://srv"}}}
	d := map[string]any{"type": "login", "login": map[string]any{"username": "adm", "password": "old"}, "connect": map[string]any{"tool": "vnc", "host": "srv"}, "logins": list}
	n := 0
	sameAccount(d, device{addr: "srv:22", user: "adm", old: "old"}, func(h, l map[string]any) { n++; l["password"] = "new" })
	got := []any{d["login"].(map[string]any)["password"]}
	for _, e := range list {
		got = append(got, e.(map[string]any)["password"])
	}
	if want := []any{"new", "new", "old", "new", "new", "old", "old"}; !reflect.DeepEqual(got, want) || n != 4 {
		t.Fatalf("%v", got)
	}
	sameAccount(d, device{addr: "srv:2201", user: "adm", old: "old"}, func(h, l map[string]any) { t.Fatal("behind another port") })
}

// Sign-ins that differ only in the port, or in nothing, can be named.
func TestLoginNames(t *testing.T) {
	refs := []signInRef{newRef("", "admin", "", "", "", "https://10.0.0.1:8443/x"), newRef("w2", "admin", "", "", "", "10.0.0.1:9443"), newRef("v6", "admin", "ssh", "fd00::1", "2222", ""),
		newRef("t1", "admin", "ssh", "sw", "0", ""), newRef("t2", "admin", "ssh", "sw", "", "")}
	for want, i := range map[string]int{"admin@10.0.0.1:8443": 0, "web:admin@10.0.0.1:9443": 1, "w2": 1, "ssh:admin@[fd00::1]:2222": 2, "admin@fd00::1": 2, "t2": 4} {
		if got, err := pickSignIn(refs, want); err != nil || got != i {
			t.Errorf("%s: %d %v", want, got, err)
		}
	}
	if _, err := pickSignIn(refs, "admin@10.0.0.1"); err == nil || !strings.Contains(err.Error(), "web:admin@10.0.0.1:9443") || !strings.Contains(err.Error(), "ssh:admin@sw (t2)") {
		t.Error(err)
	}
	// an id made to look like a user name does not take its place
	refs[4].id = "ADMIN"
	refs[0].user, refs[0].id = "ADMIN2", ""
	if _, err := pickSignIn([]signInRef{{user: "root", kind: "ssh"}, {id: "root", user: "x", kind: "ssh"}}, "root"); err == nil {
		t.Error("an id stands in for a user name")
	}
}

// An item with thousands of entries does not hold up the commands, and
// what they do not show is not lost in a save.
func TestManySignIns(t *testing.T) {
	dev := startDevice(t, "root", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.twoLogins(dev, "root")
	for i := range 20000 {
		s.data["logins"] = append(s.list("logins"), map[string]any{"username": i})
	}
	b, _ := json.Marshal(s.data)
	start := time.Now()
	var it item
	it.readSignIns(b)
	if len(it.Signs) != maxSignIns+1 {
		t.Fatalf("%d sign-ins", len(it.Signs))
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("took %s", d)
	}
	if err := cmdRotate([]string{"Backup", "--login", "root"}); err != nil || len(s.list("logins")) != 20001 || s.entry(0)["password"] != dev.password() {
		t.Fatalf("%v, %d left", err, len(s.list("logins")))
	}
}

// What found one item before items had several sign-ins still does.
func TestFindNarrowFirst(t *testing.T) {
	a, b := item{ID: "a", Personal: true}, item{ID: "b", Personal: true}
	a.Data = itemData{Name: "One", Login: &loginData{Username: "octo", URLs: []string{"https://git.example"}}}
	b.Data = itemData{Name: "Two", Login: &loginData{Username: "x", URLs: []string{"https://two.example", "https://git.example/two", "https://only.example"}}}
	if it, err := find([]item{a, b}, "git.example"); err != nil || it.ID != "a" {
		t.Fatalf("%v %v", it.ID, err)
	}
	if it, err := find([]item{a, b}, "only.example"); err != nil || it.ID != "b" {
		t.Fatalf("%v %v", it.ID, err)
	}
	if !b.matches("git.example") {
		t.Fatal("list looks everywhere")
	}
}
