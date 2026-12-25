package main

import (
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// An id prefix shared by several items picks none of them, and short ids
// (from a strange server) do not crash the list.
func TestFindAmbiguousPrefix(t *testing.T) {
	mk := func(id, name string) item {
		it := item{ID: id}
		it.Data.Name = name
		return it
	}
	items := []item{mk("abcdef01-1111", "Router"), mk("abcdef01-2222", "Switch"), mk("12345678-3333", "Firewall"), mk("x", "Short")}
	if _, err := find(items, "abcdef01"); err == nil || !strings.Contains(err.Error(), "2 items have ids starting with") {
		t.Fatalf("ambiguous prefix: %v", err)
	}
	if it, err := find(items, "abcdef01-2"); err != nil || it.Data.Name != "Switch" {
		t.Fatalf("longer prefix: %+v %v", it, err)
	}
	if it, err := find(items, "12345678"); err != nil || it.Data.Name != "Firewall" {
		t.Fatalf("unique prefix: %+v %v", it, err)
	}
	if it, err := find(items, "x"); err != nil || it.Data.Name != "Short" {
		t.Fatalf("full short id: %+v %v", it, err)
	}
	if shortID("x") != "x" || shortID("abcdef01-1111") != "abcdef01" {
		t.Fatal("shortID")
	}
}

// A name somebody gave an item of a shared vault does not win over an item
// of another vault; in the own personal vault the exact name does.
func TestFindSharedName(t *testing.T) {
	mk := func(id, vault, name string, personal bool) item {
		it := item{ID: id, VaultID: vault, Personal: personal}
		it.Data.Name = name
		return it
	}
	mine, theirs := mk("a", "v1", "Router Belgrade", true), mk("b", "v2", "router", false)
	if it, err := find([]item{mine, theirs}, "router"); err == nil || !strings.Contains(err.Error(), "use the id") {
		t.Fatalf("picked %q of a shared vault: %v", it.Data.Name, err)
	}
	if it, err := find([]item{theirs, mk("c", "v2", "router 2", false)}, "router"); err != nil || it.ID != "b" {
		t.Fatalf("the same vault: %+v %v", it, err)
	}
	if it, err := find([]item{mk("d", "v1", "router", true), mk("e", "v2", "router 2", false)}, "router"); err != nil || it.ID != "d" {
		t.Fatalf("the own exact name: %+v %v", it, err)
	}
}

// A damaged list of known SSH keys stops the change instead of trusting
// every key again.
func TestKnownHostsDamaged(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"APPDATA", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"} {
		t.Setenv(v, dir)
	}
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	p, err := knownHostsPath()
	if err != nil || !strings.HasPrefix(p, dir) {
		t.Fatalf("not in the test folder: %s %v", p, err)
	}
	for range 2 { // new, then known
		if err := hostKeyCheck("sw1:22", nil, key); err != nil {
			t.Fatal(err)
		}
	}
	if left, _ := filepath.Glob(p + ".*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	for _, bad := range []string{`{"sw1:22": "AAA`, "null", ""} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := hostKeyCheck("sw1:22", nil, key); err == nil || !strings.Contains(err.Error(), "damaged") {
			t.Fatalf("%q: %v", bad, err)
		}
		if b, _ := os.ReadFile(p); string(b) != bad {
			t.Fatalf("%q was replaced", bad)
		}
	}
}

// What a device answers (and a host name from a shared item) reaches the
// terminal without escape sequences.
func TestFailLineSafe(t *testing.T) {
	got := failLine("router", errors.New("the device refused the change: exit 1 \x1b]0;owned\x07\x1b[2J done\nnext"))
	if strings.ContainsAny(got, "\x1b\x07\n") || !strings.HasPrefix(got, "router: the device refused") {
		t.Fatalf("failLine = %q", got)
	}
}
