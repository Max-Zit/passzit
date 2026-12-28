package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/max-zit/passzit/internal/update"
)

type fakeSys struct {
	mu   sync.Mutex
	cmds []string
	ver  string
	// pkg is the version the package database records ("": not installed
	// from a package); rpm makes it an rpm installation
	pkg string
	rpm bool
}

func (f *fakeSys) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	switch {
	case strings.HasSuffix(name, "passzit-server") && len(args) == 1 && args[0] == "-version":
		return []byte("passzit-server " + f.ver), nil
	case name == "dpkg-query" && f.pkg != "" && !f.rpm:
		return []byte("install ok installed " + f.pkg), nil
	case name == "rpm" && f.pkg != "" && f.rpm:
		return []byte(f.pkg), nil
	case name == "dpkg-query" || name == "rpm":
		return nil, errors.New(name + ": not installed")
	}
	return nil, nil
}

func (f *fakeSys) ran(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func newHelper(t *testing.T) (*Helper, *fakeSys) {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "var/lib/passzit")
	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/passzit-server"), []byte("old program"), 0o755)
	_ = os.MkdirAll(filepath.Join(root, "etc/passzit"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/passzit/server.env"), []byte("# config\nPASSZIT_DB=postgres://cz:pw@localhost/cz\n"), 0o600)
	fs := &fakeSys{ver: "0.3.0", pkg: "0.3.0"}
	h := &Helper{DataDir: data, CacheDir: filepath.Join(root, "var/cache/passzit"), Root: root, EnvFile: "/etc/passzit/server.env",
		Binary: "/usr/bin/passzit-server", Run: fs.run,
		Dump: func(_ context.Context, url, path string) error {
			return os.WriteFile(path, []byte("dump of "+url), 0o600)
		},
		Restore: func(context.Context, string, string) error { return nil }}
	return h, fs
}

func (h *Helper) submit(t *testing.T, req Request) *Result {
	t.Helper()
	if err := Submit(h.DataDir, req); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if Pending(h.DataDir) {
		t.Fatal("request not removed")
	}
	r, err := ReadResult(h.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func releaseServer(t *testing.T, version string, pkg []byte) (string, func()) {
	return releaseServerFormat(t, version, "deb", pkg)
}

func releaseServerFormat(t *testing.T, version, format string, pkg []byte) (string, func()) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pkg)
	name := "passzit-server_" + version + "_" + runtime.GOARCH + "." + format
	m := update.Manifest{Product: "passzit", Version: version, Files: []update.File{{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg)), Kind: "server", Format: format, Platform: "linux-" + runtime.GOARCH}}}
	raw, _ := json.Marshal(m)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "manifest.json"):
			_, _ = w.Write(raw)
		case strings.HasSuffix(r.URL.Path, "manifest.json.sig"):
			_, _ = w.Write(update.Sign(raw, priv))
		case strings.HasSuffix(r.URL.Path, name):
			_, _ = w.Write(pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	return srv.URL, func() { srv.Close(); update.TrustedKeys = old }
}

func TestUpdateInstalls(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", RequestedBy: "admin"})
	if r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	if !fs.ran("apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y -q --allow-downgrades "+filepath.Join(h.CacheDir, "packages")) || !fs.ran("systemctl restart passzit-server") {
		t.Fatalf("commands %v", fs.cmds)
	}
	backups, _ := os.ReadDir(filepath.Join(h.CacheDir, "backups"))
	if len(backups) != 2 {
		t.Fatalf("backups %v", backups)
	}
}

func TestUpdateRollsBack(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	restored := false
	h.Restore = func(context.Context, string, string) error { restored = true; return nil }
	// The package "installs" a new program; the rollback puts the old one back.
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/passzit-server"), []byte("new program"), 0o755)
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "rolled-back" || !restored {
		t.Fatalf("result %+v (restored %v)", r, restored)
	}
	if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/passzit-server")); string(b) != "old program" {
		t.Fatalf("program after the rollback: %q", b)
	}
}

func TestUpdateRefused(t *testing.T) {
	h, fs := newHelper(t)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.2.0"}); r.Status != "not-started" || !strings.Contains(r.Message, "not newer") {
		t.Fatalf("downgrade: %+v", r)
	}
	src, done := releaseServer(t, "0.4.0", []byte("pkg"))
	defer done()
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))} // another key
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "not-started" || !strings.Contains(r.Message, "not signed") {
		t.Fatalf("unsigned: %+v", r)
	}
	if fs.ran("apt-get") {
		t.Fatal("installed something")
	}
}

func TestTimeZoneAndNetwork(t *testing.T) {
	h, fs := newHelper(t)
	if r := h.submit(t, Request{Action: ActionTimeZone, TimeZone: "Europe/Belgrade"}); r.Status != "done" || !fs.ran("timedatectl set-timezone Europe/Belgrade") {
		t.Fatalf("time zone: %+v", r)
	}
	if r := h.submit(t, Request{Action: ActionTimeZone, TimeZone: "Europe/Belgrade; reboot"}); r.Status != "failed" {
		t.Fatalf("bad zone: %+v", r)
	}
	net := &NetworkConfig{Address: "192.168.1.20/24", Gateway: "192.168.1.1", DNS: []string{"1.1.1.1"}}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: net}); r.Status != "failed" || !strings.Contains(r.Message, "appliance") {
		t.Fatalf("network outside the appliance: %+v", r)
	}
	_ = os.WriteFile(filepath.Join(h.Root, ApplianceMarker), nil, 0o644)
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return []byte(`[{"dst":"default","gateway":"192.168.1.1","dev":"ens18"}]`), nil
		}
		return fs.run(ctx, name, args...)
	}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: net}); r.Status != "done" {
		t.Fatalf("network: %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(h.Root, NetworkFile))
	if !strings.Contains(string(b), "Name=ens18") || !strings.Contains(string(b), "Address=192.168.1.20/24") || !strings.Contains(string(b), "DNS=1.1.1.1") {
		t.Fatalf("network file:\n%s", b)
	}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{Address: "192.168.1.20/24", Gateway: "10.0.0.1", DNS: []string{"1.1.1.1"}}}); r.Status != "failed" {
		t.Fatalf("gateway outside the network: %+v", r)
	}
}

// The server shuts down while the new version is checked: the rollback
// still runs to its end.
func TestUpdateRollsBackWhenInterrupted(t *testing.T) {
	h, _ := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	ctx, stop := context.WithCancel(context.Background())
	h.Healthy = func(ctx context.Context) error { stop(); return ctx.Err() }
	restored, started := false, false
	h.Restore = func(ctx context.Context, _, _ string) error { restored = ctx.Err() == nil; return ctx.Err() }
	run := h.Run
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if restored && name == "systemctl" && args[0] == "start" {
			started = ctx.Err() == nil
		}
		return run(ctx, name, args...)
	}
	if r := h.update(ctx, Request{Action: ActionUpdate, Version: "0.4.0"}, Result{}); r.Status != "rolled-back" || !restored || !started {
		t.Fatalf("result %+v, restored %v, started %v", r, restored, started)
	}
}

// After a rollback that could only put the old program back, the package
// database still records the new version: installing it again must
// reinstall the package, not skip it as installed (that kept the old
// program and rolled back on every attempt).
func TestUpdateReinstallsRecordedVersion(t *testing.T) {
	h, fs := newHelper(t)
	fs.pkg = "0.4.0"
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	if !fs.ran("apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y -q --reinstall " + filepath.Join(h.CacheDir, "packages", "passzit-server-0.4.0.deb")) {
		t.Fatalf("commands %v", fs.cmds)
	}
}

// A rollback installs the kept package of the previous version again, so
// the package database matches the program; a successful update keeps
// only the packages of the installed and the previous version.
func TestUpdateRollbackInstallsPreviousPackage(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	pkgDir := filepath.Join(h.CacheDir, "packages")
	_ = os.MkdirAll(pkgDir, 0o700)
	_ = os.WriteFile(filepath.Join(pkgDir, "passzit-server-0.3.0.deb"), []byte("old package"), 0o600)
	_ = os.WriteFile(filepath.Join(pkgDir, "passzit-server-0.2.0.deb"), []byte("older package"), 0o600)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			v := "0.4.0"
			if strings.HasSuffix(args[len(args)-1], "passzit-server-0.3.0.deb") {
				v = "0.3.0"
			}
			fs.mu.Lock()
			fs.pkg = v
			fs.mu.Unlock()
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "rolled-back" {
		t.Fatalf("result %+v", r)
	}
	if !fs.ran("apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install -y -q --allow-downgrades "+filepath.Join(pkgDir, "passzit-server-0.3.0.deb")) || fs.pkg != "0.3.0" {
		t.Fatalf("previous package not installed again: %v", fs.cmds)
	}

	h.Healthy = func(context.Context) error { return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	ents, _ := os.ReadDir(pkgDir)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "passzit-server-0.3.0.deb,passzit-server-0.4.0.deb" {
		t.Fatalf("kept packages %v", names)
	}
}

// The package type follows how passzit-server was installed, not which
// package tools exist.
func TestUpdatePackageType(t *testing.T) {
	h, fs := newHelper(t)
	fs.rpm = true
	src, done := releaseServerFormat(t, "0.4.0", "rpm", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "done" || !fs.ran("dnf install -y -q "+filepath.Join(h.CacheDir, "packages", "passzit-server-0.4.0.rpm")) {
		t.Fatalf("rpm: %+v %v", r, fs.cmds)
	}

	// an older recorded version than the one wanted: dnf downgrade
	fs.pkg = "0.5.0"
	if err := h.installPackage(context.Background(), "rpm", "0.4.0", "/x/passzit-server-0.4.0.rpm"); err != nil || !fs.ran("dnf downgrade -y -q /x/passzit-server-0.4.0.rpm") {
		t.Fatalf("downgrade: %v %v", err, fs.cmds)
	}

	h2, fs2 := newHelper(t)
	fs2.pkg = ""
	_ = os.WriteFile(filepath.Join(h2.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	if r := h2.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "not-started" || !strings.Contains(r.Message, "not installed from a deb or rpm package") {
		t.Fatalf("no package: %+v", r)
	}
	if v := packageVersion("1:0.9.12-1"); v != "0.9.12" {
		t.Fatalf("package version %q", v)
	}
}
