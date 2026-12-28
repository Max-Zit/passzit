package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHandle(t *testing.T) {
	if r := handle([]byte(`{"v":1,"ping":true}`)); !r.OK || r.Version == "" {
		t.Fatalf("ping %+v", r)
	}
	if r := handle([]byte(`{"v":1,"tool":"ssh","host":"h","evil":1}`)); r.OK || r.Error == "" {
		t.Fatalf("unknown field accepted %+v", r)
	}
	if r := handle([]byte(`{"v":1,"tool":"ssh","host":"-oProxyCommand=x"}`)); r.OK {
		t.Fatal("option as host accepted")
	}
}

func TestCleanupOnlyOwnFiles(t *testing.T) {
	own, err := os.CreateTemp("", "pzh-*")
	if err != nil {
		t.Fatal(err)
	}
	own.Close()
	other := filepath.Join(t.TempDir(), "pzh-not-in-temp")
	_ = os.WriteFile(other, []byte("x"), 0o600)
	cleanup([]string{"0", own.Name(), other})
	if _, err := os.Stat(own.Name()); err == nil {
		t.Error("own file left")
	}
	if _, err := os.Stat(other); err != nil {
		t.Error("a file the helper did not make was removed")
	}
}

// A temporary key that stayed after a shutdown goes at the next start; one in
// use, a folder and other files stay.
func TestOldSecretsAreRemoved(t *testing.T) {
	dir := t.TempDir()
	for _, v := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(v, dir)
	}
	old := time.Now().Add(-6 * time.Minute)
	for _, n := range []string{"pzh-old", "pzh-new", "other"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "pzh-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"pzh-old", "other", "pzh-dir"} {
		if err := os.Chtimes(filepath.Join(dir, n), old, old); err != nil {
			t.Fatal(err)
		}
	}
	removeOld(time.Now())
	for n, stays := range map[string]bool{"pzh-old": false, "pzh-new": true, "other": true, "pzh-dir": true} {
		if _, err := os.Stat(filepath.Join(dir, n)); (err == nil) != stays {
			t.Errorf("%s: there %v, want %v", n, err == nil, stays)
		}
	}
}
