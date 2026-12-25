package main

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

const (
	testVault = "11111111-1111-4111-8111-111111111111"
	testItem  = "22222222-2222-4222-8222-222222222222"
)

// fakeServer is a PassZit server with one vault and one item.
type fakeServer struct {
	t        *testing.T
	pub      []byte
	k        *keys
	kind     string
	key      []byte
	data     map[string]any
	revision int64
	gone     bool
	puts     int
	// put, when set, may answer a save itself (n counts from 1)
	put func(n int, w http.ResponseWriter) bool
	// synced runs before every answer to /api/sync
	synced func()
	c      *config
}

// startServer serves an item for dev and signs the command line in to it.
func startServer(t *testing.T, kind string, dev *fakeDevice) *fakeServer {
	t.Helper()
	home := t.TempDir()
	for _, v := range []string{"XDG_CONFIG_HOME", "APPDATA", "HOME"} {
		t.Setenv(v, home)
	}
	pub, priv, err := vaultcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	host, port, _ := net.SplitHostPort(dev.addr)
	s := &fakeServer{t: t, pub: pub, k: &keys{vaultcrypto.Random(32), priv}, kind: kind, key: vaultcrypto.Random(32), revision: 5, data: map[string]any{
		"type": "login", "name": "Switch", "notes": "n",
		"login":    map[string]any{"username": dev.user, "password": dev.pw},
		"connect":  map[string]any{"tool": "ssh", "host": host, "port": port},
		"rotation": map[string]any{"method": "linux", "days": 30.0},
	}}
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	sk := vaultcrypto.Random(32)
	sealed, err := vaultcrypto.Seal(sk, s.k.account, "passzit/cli-session/v1")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSZIT_SESSION", b64.EncodeToString(sk))
	s.c = &config{Server: srv.URL, Email: "me@example.com", Token: "t", SessionKey: sealed}
	if err := s.c.save(); err != nil {
		t.Fatal(err)
	}
	waits := saveWaits
	saveWaits = []time.Duration{0, 0, 0}
	t.Cleanup(func() { saveWaits = waits })
	return s
}

func (s *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/api/account":
		wp, _ := vaultcrypto.Seal(s.k.account, s.k.private, vaultcrypto.AADPrivateKey())
		_ = json.NewEncoder(w).Encode(map[string]any{"wrapped_private_key": wp})
	case r.URL.Path == "/api/sync":
		if s.synced != nil {
			s.synced()
		}
		wk, _ := vaultcrypto.SealTo(s.pub, s.key, vaultcrypto.AADVaultKey(testVault))
		if s.kind == "personal" {
			wk, _ = vaultcrypto.Seal(s.k.account, s.key, vaultcrypto.AADVaultKey(testVault))
		}
		name, _ := vaultcrypto.Seal(s.key, []byte("Network"), vaultcrypto.AADVaultName(testVault))
		b, _ := json.Marshal(s.data)
		d, _ := vaultcrypto.Seal(s.key, b, vaultcrypto.AADItem(testVault, testItem))
		items := []any{map[string]any{"id": testItem, "vault_id": testVault, "revision": s.revision, "data": d}}
		if s.gone {
			items = nil
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items,
			"vaults": []any{map[string]any{"id": testVault, "kind": s.kind, "wrapped_key": wk, "rights": "edit", "key_version": 1, "data": name}}})
	case r.Method == "PUT":
		s.puts++
		if s.put != nil && s.put(s.puts, w) {
			return
		}
		var q struct {
			Data     string `json:"data"`
			Revision int64  `json:"revision"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		if q.Revision != s.revision {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"error":"conflict","message":"changed"}`))
			return
		}
		s.store(q.Data)
		_ = json.NewEncoder(w).Encode(map[string]any{"revision": s.revision})
	default:
		_, _ = w.Write([]byte(`{}`))
	}
}

func (s *fakeServer) store(sealed string) {
	b, err := vaultcrypto.Open(s.key, sealed, vaultcrypto.AADItem(testVault, testItem))
	if err != nil {
		s.t.Error(err)
	}
	s.data = map[string]any{}
	_ = json.Unmarshal(b, &s.data)
	s.revision++
}

func (s *fakeServer) password() string { return rawItem{Data: s.data}.str("login", "password") }

func (s *fakeServer) list(name string) []any {
	l, _ := s.data[name].([]any)
	return l
}

func (s *fakeServer) rotate() error {
	it, err := latestItem(s.c, s.k, testItem)
	if err != nil {
		s.t.Fatal(err)
	}
	return rotateOne(s.c, s.k, it, 24)
}

func fail(w http.ResponseWriter, status int) bool {
	w.WriteHeader(status)
	_, _ = w.Write([]byte(`{"error":"x","message":"no"}`))
	return true
}

// cut ends the connection without an answer.
func cut(w http.ResponseWriter) bool {
	c, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = c.Close()
	}
	return true
}

// The device is not touched when the new password cannot be saved first.
func TestRotateSavesFirst(t *testing.T) {
	dev := startDevice(t, "admin", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.put = func(_ int, w http.ResponseWriter) bool { return fail(w, 503) }
	if err := s.rotate(); err == nil || !strings.Contains(err.Error(), "not touched") {
		t.Fatal(err)
	}
	if dev.password() != "Old-Pass-1" || s.puts != 1 {
		t.Fatalf("device %q, %d saves", dev.password(), s.puts)
	}
}

// The final save is tried again after network errors and 5xx, changes the
// item once, and keeps what other people changed meanwhile.
func TestRotateSavesAgain(t *testing.T) {
	for name, final := range map[string]func(s *fakeServer, n int, w http.ResponseWriter) bool{
		"server error, then network": func(_ *fakeServer, n int, w http.ResponseWriter) bool {
			if n == 2 {
				return fail(w, 502)
			}
			return n == 3 && cut(w)
		},
		"changed meanwhile, then an error": func(s *fakeServer, n int, w http.ResponseWriter) bool {
			if n == 2 {
				s.data["notes"] = "theirs"
				s.revision++
			}
			return n == 3 && fail(w, 500)
		},
	} {
		t.Run(name, func(t *testing.T) {
			dev := startDevice(t, "admin", "Old-Pass-1")
			s := startServer(t, "personal", dev)
			s.put = func(n int, w http.ResponseWriter) bool { return final(s, n, w) }
			if err := s.rotate(); err != nil {
				t.Fatal(err)
			}
			if s.password() != dev.password() || s.password() == "Old-Pass-1" || len(s.list("history")) != 1 || len(s.list("fields")) != 0 {
				t.Fatalf("device %q, item %v", dev.password(), s.data)
			}
			if strings.HasPrefix(name, "changed") && s.data["notes"] != "theirs" {
				t.Fatalf("somebody's note was lost: %v", s.data)
			}
		})
	}
}

// A save that worked but whose answer was lost is not taken for somebody
// else's change.
func TestSaveAnswerLost(t *testing.T) {
	dev := startDevice(t, "admin", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	inner := http.Handler(s)
	lost := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" && s.puts == 1 {
			lost = true
			inner.ServeHTTP(httptest.NewRecorder(), r)
			cut(w)
			return
		}
		inner.ServeHTTP(w, r)
	}))
	defer srv.Close()
	s.c.Server = srv.URL
	if err := s.rotate(); err != nil || !lost {
		t.Fatalf("%v, lost %v", err, lost)
	}
	if s.password() != dev.password() || len(s.list("history")) != 1 || len(s.list("fields")) != 0 {
		t.Fatalf("item %v", s.data)
	}
}

// When the final save fails for good the message names the hidden field and
// does not print the password, unless the item no longer holds it.
func TestRotateFinalSaveFails(t *testing.T) {
	for _, gone := range []bool{false, true} {
		dev := startDevice(t, "admin", "Old-Pass-1")
		s := startServer(t, "personal", dev)
		s.put = func(n int, w http.ResponseWriter) bool {
			s.gone = gone && n > 1
			return n > 1 && fail(w, 503)
		}
		err := s.rotate()
		if err == nil || strings.Contains(err.Error(), dev.password()) != gone {
			t.Fatalf("gone %v: %v", gone, err)
		}
		if gone {
			continue
		}
		f := s.list("fields")
		if s.puts != 1+1+len(saveWaits) || !strings.Contains(err.Error(), unconfirmedField) || s.password() != "Old-Pass-1" || len(f) != 1 || !isUnconfirmed(f[0], dev.password()) {
			t.Fatalf("%d saves, %v, item %v", s.puts, err, s.data)
		}
	}
}

// Only this attempt's field is removed: an older one may hold a password
// that is the right one.
func TestOlderFieldStays(t *testing.T) {
	dev := startDevice(t, "admin", "Old-Pass-1")
	s := startServer(t, "personal", dev)
	s.data["fields"] = []any{map[string]any{"name": unconfirmedField + " 2026-01-01 00:00 UTC", "value": "Older-1", "hidden": true}, map[string]any{"name": "PIN", "value": "1"}}
	if err := s.rotate(); err != nil {
		t.Fatal(err)
	}
	if len(s.list("fields")) != 2 {
		t.Fatalf("fields %v", s.list("fields"))
	}
}

// answer makes the command believe a person types these lines.
func answer(t *testing.T, terminal bool, lines string) {
	oldIn, oldTerm := stdin, isTerminal
	stdin, isTerminal = bufio.NewReader(strings.NewReader(lines)), func() bool { return terminal }
	t.Cleanup(func() { stdin, isTerminal = oldIn, oldTerm })
}

// rotateOut runs passzit rotate and returns everything it prints.
func rotateOut(t *testing.T, args ...string) (string, error) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	o, e := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = f, f
	err = cmdRotate(args)
	os.Stdout, os.Stderr = o, e
	_, _ = f.Seek(0, io.SeekStart)
	b, _ := io.ReadAll(f)
	return string(b), err
}

// rotate --due leaves the devices of a shared vault alone until it is
// accepted on this computer, and again after its key changed.
func TestDueNeedsAcceptedVault(t *testing.T) {
	dev := startDevice(t, "admin", "Old-Pass-1")
	s := startServer(t, "shared", dev)
	skipped := func(args ...string) {
		t.Helper()
		out, err := rotateOut(t, args...)
		if err != nil || !strings.Contains(out, `"Network" (`+testVault+`)`) || !strings.Contains(out, "--accept-vaults") || strings.Contains(out, "change: ") || strings.Contains(out, "Nothing is due") || s.puts != 0 {
			t.Fatalf("%q %v, %d saves", out, err, s.puts)
		}
	}
	skipped("--due")
	skipped("--due", "--dry-run")

	answer(t, false, "y\n")
	if _, err := rotateOut(t, "--accept-vaults"); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Fatalf("no terminal: %v", err)
	}
	answer(t, true, "\n")
	if out, err := rotateOut(t, "--accept-vaults"); err != nil || !strings.Contains(out, "not accepted:") {
		t.Fatalf("no: %q %v", out, err)
	}
	skipped("--due")
	answer(t, true, "y\n")
	if out, err := rotateOut(t, "--accept-vaults"); err != nil || !strings.Contains(out, "accepted: \"Network\"") {
		t.Fatalf("yes: %q %v", out, err)
	}
	if out, err := rotateOut(t, "--accept-vaults"); err != nil || !strings.Contains(out, "already accepted") {
		t.Fatalf("again: %q %v", out, err)
	}

	first := s.key
	s.key = vaultcrypto.Random(32)
	skipped("--due")
	// the key changes between the list and the change
	s.key = first
	n := 0
	s.synced = func() {
		if n++; n == 2 {
			s.key = vaultcrypto.Random(32)
		}
	}
	if out, err := rotateOut(t, "--due"); err == nil || !strings.Contains(out, "not touched") || s.puts != 0 || dev.password() != "Old-Pass-1" {
		t.Fatalf("new key meanwhile: %q %v", out, err)
	}
	s.synced, s.key = nil, first
	if out, err := rotateOut(t, "--due"); err != nil || !strings.Contains(out, "changed: Switch") || s.password() != dev.password() {
		t.Fatalf("accepted: %q %v", out, err)
	}
}

// The own vault needs no yes; one named item asks for its shared vault.
func TestRotateOneAsks(t *testing.T) {
	dev := startDevice(t, "admin", "Old-Pass-1")
	startServer(t, "personal", dev)
	answer(t, false, "")
	if out, err := rotateOut(t, "--due"); err != nil || !strings.Contains(out, "changed: Switch") {
		t.Fatalf("own vault: %q %v", out, err)
	}

	dev = startDevice(t, "admin", "Old-Pass-1")
	startServer(t, "shared", dev)
	if _, err := rotateOut(t, "Switch"); err == nil || !strings.Contains(err.Error(), "--accept-vaults") {
		t.Fatalf("no terminal: %v", err)
	}
	answer(t, true, "n\n")
	if _, err := rotateOut(t, "Switch"); err == nil || dev.password() != "Old-Pass-1" {
		t.Fatalf("no: %v", err)
	}
	answer(t, true, "yes\n")
	if out, err := rotateOut(t, "Switch"); err != nil || !strings.Contains(out, "changed: Switch") || dev.password() == "Old-Pass-1" {
		t.Fatalf("yes: %q %v", out, err)
	}
	c, err := loadConfig()
	if err != nil || len(c.VaultsOK) != 1 || c.SessionKey == "" {
		t.Fatalf("not remembered: %+v %v", c, err)
	}
}
