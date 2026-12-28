package main

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"
)

// A member who may only use or read items of a vault does not change the
// device: the new password could not be saved.
func TestRotateNeedsEditRights(t *testing.T) {
	items := []rawItem{{ID: "a", Rights: "use"}, {ID: "b", Rights: "view"}, {ID: "c", Rights: "edit"}, {ID: "d", Rights: "manage"}, {ID: "e"}}
	ok, skipped := changeable(items)
	if len(ok) != 2 || ok[0].ID != "c" || ok[1].ID != "d" || len(skipped) != 3 {
		t.Fatalf("ok %v skipped %v", ok, skipped)
	}
	// rotateOne refuses before it connects (no address: it would fail on that otherwise)
	if err := rotateOne(&config{}, nil, rawItem{Rights: "view"}, 24); err == nil || !strings.Contains(err.Error(), "Add and change") {
		t.Fatalf("view rights: %v", err)
	}
}

// PowerShell also ends strings at ‘ ’ ‚ ‛: values with them change the
// password and nothing else.
func TestWindowsQuotes(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	old := "it’s'‘x‚y‛'); Remove-Item C:\\ -Recurse; ('"
	dev := startDevice(t, "admin", old)
	if err := changeOnDevice("windows", dev.addr, "admin", old, "New-Pass-2"); err != nil {
		t.Fatal(err)
	}
	if dev.password() != "New-Pass-2" {
		t.Fatalf("the device has %q", dev.password())
	}
	// the values go in as base64 on one line, never into the script
	if v := windowsValues("admin", old, "New-Pass-2"); strings.Trim(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/= \n") != "" || strings.Count(v, " ") != 2 || strings.Count(v, "\n") != 1 {
		t.Fatalf("values %q", v)
	}
	ps := windowsRead + windowsChange
	// the script is sent as UTF-16 base64 (what -EncodedCommand reads)
	raw, _ := base64.StdEncoding.DecodeString(utf16Base64(ps))
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(raw[2*i:])
	}
	if string(utf16.Decode(u)) != ps {
		t.Fatal("UTF-16 encoding")
	}
}

func TestSafeOutput(t *testing.T) {
	cases := []struct {
		in    string
		lines bool
		want  string
	}{
		{"GitHub", false, "GitHub"},
		{"a\x1b]0;owned\x07b", false, "a]0;ownedb"},
		{"x\x1b[2J\u009b31my", false, "x[2J31my"},
		{"one\ntwo\tthree\r", false, "one two three "},
		{"one\ntwo\tthree\r", true, "one\ntwo\tthree "},
		{"abc\u202Edef\u2066", false, "abcdef"},
		{"bad\xffutf8", false, "bad\uFFFDutf8"},
		{"Žika čeka 日本", false, "Žika čeka 日本"},
	}
	for _, c := range cases {
		if got := safe(c.in, c.lines); got != c.want {
			t.Errorf("safe(%q, %v) = %q, want %q", c.in, c.lines, got, c.want)
		}
	}
	if hasControl("Pass word-1!") || !hasControl("pw\x1b[0m") || !hasControl("pw\n") {
		t.Error("hasControl")
	}
}

// "use" rights: like the web vault, notes and the whole item stay hidden.
func TestUseRightsHideNotes(t *testing.T) {
	if mayRead("use") || !mayRead("view") || !mayRead("edit") || !mayRead("manage") {
		t.Fatal("mayRead")
	}
}
