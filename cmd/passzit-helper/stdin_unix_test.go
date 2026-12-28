//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/connect"
)

// What a program reads from its input is there although the helper goes on
// (and ends) right after the start.
func TestStdinReachesTheProgram(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	if err := run(&connect.Action{Program: "/bin/sh", Args: []string{"-c", `sleep 0.3; cat > "$1.part"; mv "$1.part" "$1"`, "sh", out}, Stdin: "Secret-3\n"}); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil {
			if string(b) != "Secret-3\n" {
				t.Fatalf("got %q", b)
			}
			return
		}
	}
	t.Fatal("the program did not run")
}
