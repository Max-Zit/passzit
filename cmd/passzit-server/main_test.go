package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// The embedded development database gets a random password, kept in the
// data directory for the next start.
func TestEmbeddedDBPassword(t *testing.T) {
	dir := t.TempDir()
	p1, saved, err := embeddedDBPassword(dir)
	if err != nil || saved || len(p1) != 48 {
		t.Fatalf("new password %q saved %v: %v", p1, saved, err)
	}
	p2, _, _ := embeddedDBPassword(dir)
	if p1 == p2 {
		t.Fatal("not random")
	}
	if err := saveEmbeddedDBPassword(dir, p1); err != nil {
		t.Fatal(err)
	}
	got, saved, err := embeddedDBPassword(dir)
	if err != nil || !saved || got != p1 {
		t.Fatalf("saved password %q %v: %v", got, saved, err)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(dir, "pgpassword")); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode())
		}
	}
	_ = os.WriteFile(filepath.Join(dir, "pgpassword"), []byte("x' ; DROP"), 0o600)
	if _, _, err := embeddedDBPassword(dir); err == nil {
		t.Fatal("a password that is not hex was used")
	}
}
