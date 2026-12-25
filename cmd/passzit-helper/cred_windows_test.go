package main

import (
	"os/exec"
	"testing"

	"github.com/max-zit/passzit/internal/connect"
)

// A password the user saved in Windows for a computer is neither replaced
// nor removed; our own (for this logon session) is.
func TestSavedCredentialStays(t *testing.T) {
	const target = "TERMSRV/pz-test.invalid"
	remove := func() { _ = exec.Command("cmdkey", "/delete:"+target).Run() }
	remove()
	t.Cleanup(remove)
	ours := &connect.WinCred{Target: target, User: "passzit", Password: "test-value"}
	if err := writeCred(ours); err != nil {
		t.Skipf("no credential store here: %v", err)
	}
	if savedCred(target) {
		t.Fatal("our own counts as saved by the user")
	}
	deleteCred(target)
	if out, err := exec.Command("cmdkey", "/add:"+target, "/user:somebody", "/pass:test-value").CombinedOutput(); err != nil {
		t.Skipf("cmdkey: %v %s", err, out)
	}
	if !savedCred(target) {
		t.Skip("this Windows keeps no passwords beyond the session")
	}
	a := &connect.Action{Program: "where.exe", Args: []string{"where.exe"}, Cred: ours, Response: connect.Response{OK: true}}
	if err := run(a); err != nil {
		t.Fatal(err)
	}
	if a.Response.Copy != "password" || a.Cred != nil {
		t.Fatalf("the password is not offered for the clipboard: %+v", a.Response)
	}
	deleteCred(target)
	if !savedCred(target) {
		t.Fatal("the saved password is gone")
	}
}
