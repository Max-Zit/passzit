package main

import (
	"bufio"
	"cmp"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// fakeDevice is an SSH server with one account whose password can change
// the way Linux (passwd), RouterOS (/password) or Windows (ChangePassword) do.
type fakeDevice struct {
	mu       sync.Mutex
	user, pw string
	addr     string
	// how a change ends: "" normal, "drop": the connection ends after the
	// device took the password, "other": it got some other password,
	// "refuse": RouterOS says no with a text and no error status, "silent":
	// nothing changes and nothing tells so
	after string
}

func startDevice(t *testing.T, user, pw string) *fakeDevice {
	t.Helper()
	d := &fakeDevice{user: user, pw: pw}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(priv)
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if c.User() == d.user && string(p) == d.pw {
			return nil, nil
		}
		return nil, fmt.Errorf("denied")
	}}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	d.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(c, cfg)
		}
	}()
	return d
}

func (d *fakeDevice) password() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pw
}

func (d *fakeDevice) set(old, nw string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.after == "silent" {
		return true
	}
	if old != d.pw || d.after == "refuse" {
		return false
	}
	d.pw = nw
	if d.after == "other" {
		d.pw = "Somebody-Else-1"
	}
	return true
}

func (d *fakeDevice) serve(c net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, in, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			status := func(code uint32) {
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{code}))
			}
			for req := range in {
				switch req.Type {
				case "pty-req":
					_ = req.Reply(true, nil)
				case "exec":
					_ = req.Reply(true, nil)
					cmd := string(req.Payload[4:])
					code := d.run(ch, cmd)
					if d.after == "drop" || d.after == "other" {
						_ = c.Close()
						return
					}
					status(code)
					return
				default:
					_ = req.Reply(false, nil)
				}
			}
		}()
	}
}

func (d *fakeDevice) run(ch ssh.Channel, cmd string) uint32 {
	switch {
	case strings.HasSuffix(cmd, "passwd"):
		rd := bufio.NewReader(ch)
		ask := func(p string) string {
			_, _ = ch.Write([]byte(p))
			l, _ := rd.ReadString('\n')
			return strings.TrimSpace(l)
		}
		old := ask("Changing password for " + d.user + ".\r\nCurrent password: ")
		n1 := ask("\r\nNew password: ")
		n2 := ask("\r\nRetype new password: ")
		if n1 != n2 || !d.set(old, n1) {
			_, _ = ch.Write([]byte("passwd: Authentication token manipulation error\r\n"))
			return 10
		}
		_, _ = ch.Write([]byte("passwd: password updated successfully\r\n"))
		return 0
	case strings.HasPrefix(cmd, "/password "):
		get := func(k string) string {
			i := strings.Index(cmd, k+`="`)
			if i < 0 {
				return ""
			}
			v := cmd[i+len(k)+2:]
			return strings.ReplaceAll(v[:strings.Index(v, `"`)], `\$`, `$`)
		}
		if get("new-password") != get("confirm-new-password") || !d.set(get("old-password"), get("new-password")) {
			_, _ = ch.Write([]byte("failure: old password is not valid\r\n"))
		}
		return 0
	case strings.HasPrefix(cmd, "powershell "):
		raw, _ := base64.StdEncoding.DecodeString(cmd[strings.LastIndex(cmd, " ")+1:])
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(raw[2*i:])
		}
		ps := string(utf16.Decode(u))
		line, _ := bufio.NewReader(ch).ReadString('\n')
		var args []string
		for _, f := range strings.Split(strings.TrimSpace(line), " ") {
			v, err := base64.StdEncoding.DecodeString(f)
			if err != nil {
				return 1
			}
			args = append(args, string(v))
		}
		// event logs keep the command line and the script: no value there
		for _, v := range append(args, strings.Fields(line)...) {
			if v == "" || strings.Contains(ps, v) || strings.Contains(cmd, v) {
				_, _ = ch.Write([]byte("a value is in the command line"))
				return 1
			}
		}
		if len(args) != 3 || args[0] != d.user || !d.set(args[1], args[2]) {
			_, _ = ch.Write([]byte("The specified network password is not correct."))
			return 1
		}
		return 0
	}
	return 127
}

func TestChangeOnDevice(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	for _, method := range []string{"linux", "mikrotik", "windows"} {
		dev := startDevice(t, "admin", "Old-Pass-1")
		nw, err := newDevicePassword(24)
		if err != nil {
			t.Fatal(err)
		}
		if err := changeOnDevice(method, dev.addr, "admin", "Old-Pass-1", nw); err != nil {
			t.Fatalf("%s: %v", method, err)
		}
		if dev.password() != nw {
			t.Fatalf("%s: the device still has %q", method, dev.password())
		}
		if err := sshCheck(dev.addr, "admin", nw); err != nil {
			t.Fatalf("%s: the new password does not sign in: %v", method, err)
		}
		// a wrong current password changes nothing
		if err := changeOnDevice(method, dev.addr, "admin", "wrong", "x"); err == nil {
			t.Fatalf("%s: a wrong current password was accepted", method)
		}
	}
}

func TestDue(t *testing.T) {
	now := time.Now()
	it := rawItem{Data: map[string]any{"rotation": map[string]any{"method": "linux", "days": float64(30)}}}
	if !it.due(now) {
		t.Error("never changed: due")
	}
	it.Data["rotation"].(map[string]any)["last"] = now.Add(-10 * 24 * time.Hour).Format(time.RFC3339)
	if it.due(now) {
		t.Error("changed 10 days ago, every 30: not due")
	}
	it.Data["rotation"].(map[string]any)["last"] = now.Add(-31 * 24 * time.Hour).Format(time.RFC3339)
	if !it.due(now) {
		t.Error("changed 31 days ago: due")
	}
	if (rawItem{Data: map[string]any{}}).due(now) {
		t.Error("no setting: never due")
	}
}

// rotateOne never loses a new password: a change the device made although
// the connection failed is saved, one that cannot be checked is kept in a
// hidden field, and a device that kept the old one or was not reached leaves
// the item as it was. Every change is preceded by a save of that field.
func TestRotateKeepsPassword(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	key := vaultcrypto.Random(32)
	const vid, id = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	for _, c := range []struct {
		name, after   string
		method        string
		offline       bool
		ok            bool
		saves, hidden int
	}{
		{name: "normal", ok: true, saves: 2},
		{name: "connection lost after the change", after: "drop", ok: true, saves: 2},
		{name: "neither password works", after: "other", saves: 1, hidden: 1},
		{name: "device not reached", offline: true, saves: 2},
		{name: "refused with a text only", after: "refuse", method: "mikrotik", saves: 2},
		{name: "not changed, no error", after: "silent", saves: 2},
	} {
		t.Run(c.name, func(t *testing.T) {
			dev := startDevice(t, "admin", "Old-Pass-1")
			dev.after = c.after
			host, port, _ := net.SplitHostPort(dev.addr)
			if c.offline {
				l, _ := net.Listen("tcp", "127.0.0.1:0")
				_, port, _ = net.SplitHostPort(l.Addr().String())
				_ = l.Close()
			}
			var saved []map[string]any
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "PUT" {
					var q struct {
						Data string `json:"data"`
					}
					_ = json.NewDecoder(r.Body).Decode(&q)
					plain, err := vaultcrypto.Open(key, q.Data, vaultcrypto.AADItem(vid, id))
					if err != nil {
						t.Error(err)
					}
					var m map[string]any
					_ = json.Unmarshal(plain, &m)
					saved = append(saved, m)
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			it := rawItem{ID: id, VaultID: vid, Key: key, Rights: "edit", Data: map[string]any{
				"login":    map[string]any{"username": "admin", "password": "Old-Pass-1"},
				"connect":  map[string]any{"tool": "ssh", "host": host, "port": port},
				"rotation": map[string]any{"method": cmp.Or(c.method, "linux"), "days": 30.0},
			}}
			err := rotateOne(&config{Server: srv.URL, Token: "t"}, nil, it, 24)
			if (err == nil) != c.ok || len(saved) != c.saves {
				t.Fatalf("err %v, %d saves", err, len(saved))
			}
			// first the field alone, whatever comes after
			if f, _ := saved[0]["fields"].([]any); len(f) != 1 || saved[0]["login"].(map[string]any)["password"] != "Old-Pass-1" {
				t.Fatalf("first save: %v", saved[0])
			}
			last := saved[len(saved)-1]
			pw := last["login"].(map[string]any)["password"].(string)
			fields, _ := last["fields"].([]any)
			if len(fields) != c.hidden {
				t.Fatalf("fields %v", fields)
			}
			if !c.ok && pw != "Old-Pass-1" {
				t.Fatalf("not changed, but the item has %q", pw)
			}
			if c.ok && pw != dev.password() {
				t.Fatalf("saved %q, the device has %q", pw, dev.password())
			}
			if c.hidden == 1 {
				f := fields[0].(map[string]any)
				if pw != "Old-Pass-1" || f["hidden"] != true || strings.Contains(err.Error(), f["value"].(string)) {
					t.Fatalf("password %q, field %v, message %v", pw, f, err)
				}
			}
		})
	}
}
