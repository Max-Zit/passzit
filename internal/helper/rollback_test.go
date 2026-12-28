package helper

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// failingUpdate is a server whose update to 0.4.0 does not come up.
func failingUpdate(t *testing.T) (*Helper, *fakeSys) {
	t.Helper()
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	t.Cleanup(done)
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/passzit-server"), []byte("new program"), 0o755)
		}
		if name == "systemctl" && args[0] == "is-active" {
			return nil, errors.New("inactive")
		}
		return fs.run(ctx, name, args...)
	}
	return h, fs
}

// A database that does not come back: the console stays stopped (it would
// make a new, empty database), and the rollback is finished later.
func TestRollbackFailsAndResumes(t *testing.T) {
	h, fs := failingUpdate(t)
	works, tries := false, 0
	h.Restore = func(_ context.Context, url, path string) error {
		tries++
		if !h.rollbackPending() {
			t.Error("the database is taken away without a note of the rollback")
		}
		if b, err := os.ReadFile(path); err != nil || !strings.HasPrefix(string(b), "dump of ") || url != "postgres://cz:pw@localhost/cz" {
			t.Errorf("restore of %q %v from %s", b, err, url)
		}
		if works {
			return nil
		}
		return errors.New("pg_restore: no space left")
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "failed" || !strings.Contains(r.Message, "no space left") || !strings.Contains(r.Message, ".dump") {
		t.Fatalf("result %+v", r)
	}
	if fs.ran("systemctl start passzit-server") || !fs.ran("systemctl start --no-block passzit-rollback.service") || !h.rollbackPending() {
		t.Fatalf("pending %v, commands %v", h.rollbackPending(), fs.cmds)
	}
	// no other update on top of it
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "not-started" || !strings.Contains(r.Message, "rollback") {
		t.Fatalf("update over an unfinished rollback: %+v", r)
	}
	// still failing: an error, so that systemd tries again
	if err := h.Resume(context.Background()); err == nil || fs.ran("start --no-block passzit-server") || !h.rollbackPending() {
		t.Fatalf("resume without success: %v %v", err, fs.cmds)
	}
	works = true
	if err := h.Resume(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r, _ := ReadResult(h.DataDir); r.Status != "rolled-back" || r.Version != "0.4.0" {
		t.Fatalf("result after the resume %+v", r)
	}
	if !fs.ran("systemctl start --no-block passzit-server") || h.rollbackPending() || tries != 3 {
		t.Fatalf("pending %v, tries %d, commands %v", h.rollbackPending(), tries, fs.cmds)
	}
	if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/passzit-server")); string(b) != "old program" {
		t.Fatalf("program %q", b)
	}
	if err := h.Resume(context.Background()); err != nil || tries != 3 {
		t.Fatalf("resume with nothing to do: %v, tries %d", err, tries)
	}
}

// The power goes off in the middle of a rollback: the note has everything
// that is needed to begin it again.
func TestRollbackAfterPowerLoss(t *testing.T) {
	h, _ := failingUpdate(t)
	h.before = map[string]bool{"users": true, "other_app": true}
	var note []byte
	h.Restore = func(context.Context, string, string) error {
		note, _ = os.ReadFile(h.rollbackPath())
		return nil
	}
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "rolled-back" {
		t.Fatalf("result %+v", r)
	}
	h2 := *h // the next start of the helper
	h2.before = nil
	_ = os.WriteFile(h.rollbackPath(), note, 0o600)
	h2.Restore = func(context.Context, string, string) error {
		if !h2.before["users"] || !h2.before["other_app"] || len(h2.before) != 2 {
			t.Errorf("relations from before the update: %v", h2.before)
		}
		return nil
	}
	if err := h2.Resume(context.Background()); err != nil || h2.rollbackPending() {
		t.Fatal(err)
	}
}

// Without a note nothing is taken away.
func TestRollbackNeedsNote(t *testing.T) {
	h, fs := failingUpdate(t)
	if err := os.MkdirAll(h.rollbackPath()+".tmp", 0o700); err != nil { // a folder in the way
		t.Fatal(err)
	}
	h.Restore = func(context.Context, string, string) error { t.Error("restored"); return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "failed" || !strings.Contains(r.Message, "could not begin") {
		t.Fatalf("result %+v", r)
	}
	if !fs.ran("systemctl start passzit-server") {
		t.Fatalf("commands %v", fs.cmds)
	}
}

func TestInterruptedPackage(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	status := "install ok half-configured 0.3.0"
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "dpkg-query" {
			return []byte(status), nil
		}
		if slices.Contains(args, "--configure") {
			status = "install ok installed 0.3.0"
		}
		return fs.run(ctx, name, args...)
	}
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "done" || !strings.Contains(strings.Join(fs.cmds, "\n"), "--force-confold --configure -a") {
		t.Fatalf("result %+v %v", r, fs.cmds)
	}
	status = "deinstall ok config-files 0.3.0" // removed
	if _, _, err := h.installedPackage(context.Background()); err == nil {
		t.Fatal("a removed package counts as installed")
	}

	// another package was interrupted: apt says so, and then it works
	h2, fs2 := newHelper(t)
	apt, configured := 0, false
	h2.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		configured = configured || slices.Contains(args, "--configure")
		if slices.Contains(args, "apt-get") {
			if apt++; !configured {
				return nil, errors.New("E: dpkg was interrupted, you must manually run 'dpkg --configure -a' to correct the problem.")
			}
		}
		return fs2.run(ctx, name, args...)
	}
	if err := h2.installPackage(context.Background(), "deb", "0.4.0", "/x.deb"); err != nil || apt != 2 {
		t.Fatalf("%v after %d tries", err, apt)
	}
}

func TestPGEnv(t *testing.T) {
	for in, want := range map[string][]string{
		"postgres://u:p%40%26w@db.example.com/pz?sslmode=verify-full&sslrootcert=/etc/ca.pem&connect_timeout=5": {"PGHOST=db.example.com", "PGPORT=5432", "PGUSER=u", "PGPASSWORD=p@&w", "PGDATABASE=pz", "PGSSLMODE=verify-full", "PGSSLROOTCERT=/etc/ca.pem", "PGCONNECT_TIMEOUT=5"},
		"postgresql://u@[2001:db8::5]/pz":            {"PGHOST=2001:db8::5", "PGPORT=5432"},
		"postgres://u@[2001:db8::5]:5433/pz":         {"PGHOST=2001:db8::5", "PGPORT=5433"},
		"postgres:///pz?host=/run/postgresql&user=u": {"PGHOST=/run/postgresql", "PGUSER=u", "PGDATABASE=pz"},
	} {
		env, err := pgEnv(in)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !slices.Contains(env, w) {
				t.Errorf("%s: no %s in %v", in, w, env)
			}
		}
	}
	if _, err := pgEnv("mysql://x"); err == nil {
		t.Error("another database accepted")
	}
}

// dpkg asks about a changed conffile when a package brings another version
// of it, and helpers before 0.9.21 then stop in the middle of the update.
// Until those are gone, server.env must stay as it is (new settings go into
// the guide, not here).
func TestServerEnvUnchanged(t *testing.T) {
	b, err := os.ReadFile("../../packaging/linux/server.env")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(strings.ReplaceAll(string(b), "\r\n", "\n")))
	if got := hex.EncodeToString(sum[:]); got != "53ae0252c249fa406eb80617e75448043198b9a3be05be17363538a3274cfe34" {
		t.Fatalf("packaging/linux/server.env changed (%s): updates from versions before 0.9.21 would stop at a dpkg question", got)
	}
}

func TestNetworkGoesBack(t *testing.T) {
	pause := retryPause
	retryPause = time.Millisecond
	defer func() { retryPause = pause }()
	h, fs := newHelper(t)
	_ = os.WriteFile(filepath.Join(h.Root, ApplianceMarker), nil, 0o644)
	_ = os.WriteFile(filepath.Join(h.Root, "etc/hostname"), []byte("vault\n"), 0o644)
	file := filepath.Join(h.Root, NetworkFile)
	_ = os.MkdirAll(filepath.Dir(file), 0o755)
	const old = "[Network]\nAddress=192.168.1.20/24\nGateway=192.168.1.1\n"
	_ = os.WriteFile(file, []byte(old), 0o644)
	addr, badName := `[{"addr_info":[{"local":"192.168.1.20"}]}]`, false
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		switch {
		case name == "ip" && slices.Contains(args, "addr"):
			return []byte(addr), nil
		case name == "ip":
			return []byte(`[{"dev":"ens18"}]`), nil
		case name == "hostnamectl" && badName:
			return nil, errors.New("invalid name")
		}
		return fs.run(ctx, name, args...)
	}
	content := func() string { b, _ := os.ReadFile(file); return string(b) }

	// no DHCP server answers
	r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true, Hostname: "new-name"}})
	if r.Status != "failed" || !strings.Contains(r.Message, "previous ones are back") || content() != old || !fs.ran("hostnamectl set-hostname vault") {
		t.Fatalf("without a DHCP server: %+v\n%s\n%v", r, content(), fs.cmds)
	}
	// the name is refused: nothing changes
	badName = true
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true, Hostname: "new-name"}}); r.Status != "failed" || content() != old {
		t.Fatalf("refused name: %+v\n%s", r, content())
	}
	badName = false
	// DHCP gives another address, or the same one with a lifetime
	for _, a := range []string{`[{"addr_info":[{"local":"192.168.1.77"}]}]`, `[{"addr_info":[{"local":"192.168.1.20","dynamic":true}]}]`} {
		_ = os.WriteFile(file, []byte(old), 0o644)
		addr = a
		if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{DHCP: true}}); r.Status != "done" || !strings.Contains(content(), "DHCP=ipv4") {
			t.Fatalf("DHCP %s: %+v", a, r)
		}
	}
}

func TestPGError(t *testing.T) {
	const out = "pg_restore: while PROCESSING TOC:\npg_restore: error: could not execute query: ERROR:  disk full\nCommand was: CREATE TABLE x (\n    a int\n);\n"
	if got := pgError(out); got != "pg_restore: error: could not execute query: ERROR:  disk full" {
		t.Fatal(got)
	}
	if got := pgError("exec format\n"); got != "exec format" {
		t.Fatal(got)
	}
}
