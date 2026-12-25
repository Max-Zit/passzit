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
	if err != nil || !strings.Contains(out, "changed: Backup (ssh:bzadmin@127.0.0.1)") {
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
	if err := cmdRotate([]string{"Backup"}); err == nil || !strings.Contains(err.Error(), "ssh:admin@127.0.0.1, ssh:root@127.0.0.1") {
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
