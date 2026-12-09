package web

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestCommandLineRights runs the real passzit binary as a member with fewer
// rights: rotate does not touch a device it could not save the password
// of, "use" rights do not show notes or the whole item, and item fields are
// printed without control characters.
func TestCommandLineRights(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the command-line client")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.srv.DevNo2FA = true
	readVault, rkey := sharedVault(t, admin, "Read")
	useVault, ukey := sharedVault(t, admin, "Use")
	addMember(t, admin, readVault, rkey, "bob@example.com", "view", nil)
	addMember(t, admin, useVault, ukey, "bob@example.com", "use", nil)
	admin.sync(0)
	dev := startRouter(t, "admin", "Router-Old-1")
	host, port, _ := net.SplitHostPort(dev.addr)
	p, _ := strconv.Atoi(port)
	rid := newUUID()
	admin.must("PUT", "/api/items/"+rid, putItemReq{VaultID: readVault, Data: admin.sealItem(readVault, rid, map[string]any{"type": "login", "name": "Shared router",
		"login":    map[string]any{"username": "admin", "password": "Router-Old-1"},
		"connect":  map[string]any{"tool": "ssh", "host": host, "port": p},
		"rotation": map[string]any{"method": "mikrotik", "days": 30}})}, nil)
	uid := newUUID()
	admin.must("PUT", "/api/items/"+uid, putItemReq{VaultID: useVault, Data: admin.sealItem(useVault, uid, map[string]any{"type": "login", "name": "Fill only",
		"notes": "secret notes", "login": map[string]any{"username": "svc", "password": "Use-Secret-7"}})}, nil)
	eid := newUUID()
	admin.must("PUT", "/api/items/"+eid, putItemReq{VaultID: readVault, Data: admin.sealItem(readVault, eid, map[string]any{"type": "login", "name": "Evil\x1b]0;owned\x07name",
		"notes": "line one\nline\x1b[2J two", "login": map[string]any{"username": "u\x1b[31m", "password": "pw"}})}, nil)

	bin := filepath.Join(t.TempDir(), "passzit")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", bin, "../../cmd/passzit").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	home := t.TempDir()
	run := func(stdin string, env []string, args ...string) (string, error) {
		cmd := exec.Command(bin, args...) // #nosec G204 -- the binary just built
		cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+home, "APPDATA="+home, "HOME="+home)
		cmd.Env = append(cmd.Env, env...)
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := run(bob.pw+"\n", nil, "login", "--server", e.ts.URL, "--email", bob.email); err != nil {
		t.Fatalf("login: %v %s", err, out)
	}
	unlock := exec.Command(bin, "unlock", "--raw") // #nosec G204 -- the binary just built
	unlock.Env = append(os.Environ(), "XDG_CONFIG_HOME="+home, "APPDATA="+home, "HOME="+home)
	unlock.Stdin = strings.NewReader(bob.pw + "\n")
	raw, err := unlock.Output() // only the session key (the prompt goes to stderr)
	if err != nil {
		t.Fatalf("unlock: %v", err)
	}
	session := strings.TrimSpace(string(raw))
	env := []string{"PASSZIT_SESSION=" + session}
	// view rights: skipped, the device keeps its password
	if out, err := run("", env, "rotate", "--due"); err != nil || !strings.Contains(out, "skipped: Shared router") || strings.Contains(out, "changed:") {
		t.Fatalf("rotate --due: %q %v", out, err)
	}
	if out, err := run("", env, "rotate", "Shared router"); err == nil || !strings.Contains(out, "Add and change") {
		t.Fatalf("rotate one: %q %v", out, err)
	}
	if dev.password() != "Router-Old-1" {
		t.Fatalf("the device was changed: %q", dev.password())
	}
	// use rights: fill and copy, but no notes and no whole item
	if out, err := run("", env, "get", "password", "Fill only"); err != nil || out != "Use-Secret-7" {
		t.Fatalf("password with use rights: %q %v", out, err)
	}
	for _, what := range []string{"notes", "item"} {
		if out, err := run("", env, "get", what, "Fill only"); err == nil || strings.Contains(out, "secret notes") {
			t.Fatalf("%s with use rights: %q %v", what, out, err)
		}
	}
	// no control characters from item fields reach the terminal
	out, err := run("", env, "list")
	if err != nil || !strings.Contains(out, "Evil]0;ownedname") || strings.ContainsAny(out, "\x1b\x07") {
		t.Fatalf("list: %q %v", out, err)
	}
	if out, err := run("", env, "get", "notes", eid); err != nil || out != "line one\nline[2J two" {
		t.Fatalf("notes: %q %v", out, err)
	}
	if out, err := run("", env, "get", "username", eid); err == nil || strings.Contains(out, "\x1b") {
		t.Fatalf("user name with control characters: %q %v", out, err)
	}
}
