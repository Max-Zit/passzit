package main

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
)

// The script of the windows method in a real Windows PowerShell: the values
// arrive unchanged over standard input, and a failure is an exit status.
func TestWindowsScript(t *testing.T) {
	user, old, nw := "no such user pz", "Alt ‘€’ $x\"'; exit 0", "Нова-лозинка–7 & |"
	run := func(script string) (string, error) {
		c := exec.CommandContext(t.Context(), "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", utf16Base64(script))
		c.Stdin = strings.NewReader(windowsValues(user, old, nw))
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		err := c.Run()
		return strings.TrimSpace(out.String()), err
	}
	out, err := run(windowsRead + "[Console]::Out.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($u + '|' + $o + '|' + $n)))")
	if err != nil || out != strings.TrimSpace(strings.Split(windowsValues(user+"|"+old+"|"+nw, "", ""), " ")[0]) {
		t.Fatalf("values: %v %s", err, out)
	}
	if out, err := run(windowsRead + windowsChange); err == nil {
		t.Fatalf("a user that does not exist: no error, %s", out)
	}
}
