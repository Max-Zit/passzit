package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/connect"
)

// A console program (ssh) can write to its window and read from it. With
// redirected handles the window stays black.
func TestConsoleProgramHasItsWindow(t *testing.T) {
	ps := filepath.Join(os.Getenv("SystemRoot"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(ps); err != nil {
		t.Skip("no PowerShell here")
	}
	out := filepath.Join(t.TempDir(), "a b.txt") // a space: the arguments are quoted
	script := filepath.Join(t.TempDir(), "probe.ps1")
	if err := os.WriteFile(script, []byte(`param($out)
$r = "$([Console]::IsInputRedirected) $([Console]::IsOutputRedirected) $([Console]::IsErrorRedirected)"
[IO.File]::WriteAllText("$out.part", $r)
[IO.File]::Move("$out.part", $out)
`), 0o600); err != nil {
		t.Fatal(err)
	}
	a := &connect.Action{Program: ps, Console: true, Args: []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script, out}}
	if err := run(a); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if b, err := os.ReadFile(out); err == nil {
			if got := strings.TrimSpace(string(b)); got != "False False False" {
				t.Fatalf("input, output, errors redirected: %s", got)
			}
			return
		}
	}
	t.Fatal("the program did not run")
}
