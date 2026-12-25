package helper

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/max-zit/passzit/internal/update"
)

// update installs a newer signed release: download and verify the package,
// back up the database and the current program, install, and check that
// the console comes back. If it does not, the old program and the
// database backup are put back.
func (h *Helper) update(ctx context.Context, req Request, res Result) Result {
	// Until the console is stopped nothing has changed: a download that did
	// not work is no failed version, automatic updates try it again.
	failed := "not-started"
	fail := func(format string, args ...any) Result {
		res.Status, res.Message = failed, fmt.Sprintf(format, args...)
		return res
	}
	// The version goes into a download address: only a plain version.
	if !update.ValidVersion(req.Version) {
		return fail("%q is not a version", req.Version)
	}
	installed := h.installedVersion(ctx)
	if !update.Newer(req.Version, installed) {
		return fail("version %s is not newer than the installed %s", req.Version, installed)
	}
	env := h.env()
	source := env["PASSZIT_UPDATE_SOURCE"]
	if source == "" {
		source = update.DefaultSource
	}
	hc := &http.Client{Timeout: 10 * time.Minute}
	m, source, err := update.FetchVersion(ctx, hc, source, req.Channel, req.Version)
	if err != nil {
		return fail("%v", err)
	}
	if m.Version != req.Version {
		return fail("the release is %s, not %s", m.Version, req.Version)
	}
	// The package type is the one passzit-server was installed with (a
	// Debian server may have rpm too, and the other way round).
	format, _, err := h.installedPackage(ctx)
	if err != nil {
		return fail("%v", err)
	}
	f := m.Find("server", format, "linux-"+runtime.GOARCH)
	if f == nil {
		return fail("the release has no %s package for linux-%s", format, runtime.GOARCH)
	}
	pkgDir := filepath.Join(h.CacheDir, "packages")
	if err := os.MkdirAll(pkgDir, 0o700); err != nil {
		return fail("%v", err)
	}
	// Kept under a name of its version: a failed later update rolls back
	// by installing this package again.
	pkg := packageFile(pkgDir, req.Version, format)
	h.logf("downloading %s", f.Name)
	if err := update.Download(ctx, hc, source, req.Version, *f, pkg); err != nil {
		return fail("%v", err)
	}
	// Backups for a rollback.
	bdir := filepath.Join(h.CacheDir, "backups")
	if err := os.MkdirAll(bdir, 0o700); err != nil {
		return fail("%v", err)
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	dump := filepath.Join(bdir, "passzit-"+installed+"-"+stamp+".dump")
	// The console stops first: what it saved after the backup would be lost
	// without a word when the update is rolled back.
	stopped := true
	failed = "failed"
	_, _ = h.Run(ctx, "systemctl", "stop", "passzit-server")
	defer func() {
		if stopped {
			_, _ = h.Run(context.WithoutCancel(ctx), "systemctl", "start", "passzit-server")
		}
	}()
	h.logf("backing up the database to %s", dump)
	dumpFn, restoreFn := h.dumpDB, h.restoreDB
	if h.Dump != nil {
		dumpFn, restoreFn = h.Dump, h.Restore
	}
	if err := dumpFn(ctx, env["PASSZIT_DB"], dump); err != nil {
		return fail("database backup failed, nothing was changed: %v", err)
	}
	prevBin := filepath.Join(bdir, "passzit-server-"+installed)
	if err := copyFile(h.path(h.Binary), prevBin, 0o700); err != nil {
		return fail("cannot keep the current program, nothing was changed: %v", err)
	}
	h.prune(bdir)
	h.logf("installing %s", f.Name)
	stopped = false // from here it is started below, or by the rollback
	ierr := h.installPackage(ctx, format, req.Version, pkg)
	if ierr == nil {
		_, ierr = h.Run(ctx, "systemctl", "restart", "passzit-server")
	}
	if ierr == nil {
		ierr = h.healthy(ctx, req.Version)
	}
	if ierr == nil {
		h.prunePackages(pkgDir, req.Version, installed)
		res.Status, res.Message = "done", "PassZit "+req.Version+" is installed"
		return res
	}
	// Roll back: the previous package (when it was installed by the helper
	// and is kept), the previous program and the database as it was.
	h.logf("update failed (%v); rolling back to %s", ierr, installed)
	// also when the update was interrupted (the server shuts down): half a
	// rollback would leave the old program with the new database
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTime)
	defer cancel()
	_, _ = h.Run(ctx, "systemctl", "stop", "passzit-server")
	rb := []string{}
	if prev := packageFile(pkgDir, installed, format); fileExists(prev) {
		if err := h.installPackage(ctx, format, installed, prev); err != nil {
			h.logf("the package of %s did not install again (%v); putting its program back", installed, err)
		}
	}
	// Also without the old package the package database may still show
	// the new version: the next Install then reinstalls it (installPackage).
	if err := copyFile(prevBin, h.path(h.Binary), 0o755); err != nil {
		rb = append(rb, "program: "+err.Error())
	}
	if err := restoreFn(ctx, env["PASSZIT_DB"], dump); err != nil {
		rb = append(rb, "database: "+err.Error())
	}
	_, _ = h.Run(ctx, "systemctl", "start", "passzit-server")
	res.Status = "rolled-back"
	res.Message = fmt.Sprintf("the update to %s failed (%v); version %s is running again", req.Version, ierr, installed)
	if len(rb) > 0 {
		res.Status = "failed"
		res.Message += "; the rollback was incomplete: " + strings.Join(rb, "; ")
	}
	return res
}

// rollbackTime is how long a rollback may take (TimeoutStopSec of
// passzit-helper.service is a little longer).
const rollbackTime = 15 * time.Minute

func (h *Helper) installedVersion(ctx context.Context) string {
	out, err := h.Run(ctx, h.path(h.Binary), "-version")
	if err != nil {
		return "0.0.0"
	}
	f := strings.Fields(string(out))
	if len(f) == 0 {
		return "0.0.0"
	}
	return f[len(f)-1]
}

// env reads the console's configuration file (KEY=value lines).
func (h *Helper) env() map[string]string {
	out := map[string]string{}
	f, err := os.Open(h.path(h.EnvFile)) // #nosec G304 -- the console's configuration
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// pgEnv turns a postgres:// URL into libpq variables, so the password is
// not on a command line (other users can read those).
func pgEnv(dbURL string) ([]string, error) {
	u, err := url.Parse(dbURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("PASSZIT_DB is not a postgres:// URL")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		host, port = u.Host, "5432"
	}
	pass, _ := u.User.Password()
	env := []string{"PGHOST=" + host, "PGPORT=" + port, "PGUSER=" + u.User.Username(), "PGPASSWORD=" + pass,
		"PGDATABASE=" + strings.TrimPrefix(u.Path, "/"), "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	if m := u.Query().Get("sslmode"); m != "" {
		env = append(env, "PGSSLMODE="+m)
	}
	return env, nil
}

func (h *Helper) dumpDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	// what is there before the update; a rollback drops what the console's
	// database user created after this
	before, err := publicRelations(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("listing the tables: %w", err)
	}
	h.before = before
	cmd := exec.CommandContext(ctx, "pg_dump", append([]string{"-Fc", "-f", path}, pgDumpArgs()...)...) // #nosec G204 -- fixed program, our own path and PassZit's table names
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_dump: %v: %s", err, lastLines(string(out), 3))
	}
	return os.Chmod(path, 0o600)
}

func (h *Helper) restoreDB(ctx context.Context, dbURL, path string) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	var db string
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "PGDATABASE="); ok {
			db = v
		}
	}
	// --clean drops only what the dump has: empty PassZit's part of the
	// schema first (see resetSchema).
	if err := resetSchema(ctx, dbURL, h.before); err != nil {
		return fmt.Errorf("emptying the database: %w", err)
	}
	cmd := exec.CommandContext(ctx, "pg_restore", "--clean", "--if-exists", "--no-owner", "-d", db, path) // #nosec G204 -- fixed program, our own path
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("pg_restore: %v: %s", err, lastLines(string(out), 3))
	}
	return nil
}

// installedPackage tells how passzit-server was installed (deb or rpm) and
// which version the package database records for it.
func (h *Helper) installedPackage(ctx context.Context) (format, version string, err error) {
	if out, err := h.Run(ctx, "dpkg-query", "-W", "-f=${Status} ${Version}", "passzit-server"); err == nil {
		// "install ok installed 0.9.12"
		if f := strings.Fields(string(out)); len(f) == 4 && f[2] == "installed" {
			return "deb", packageVersion(f[3]), nil
		}
	}
	if out, err := h.Run(ctx, "rpm", "-q", "--qf", "%{VERSION}", "passzit-server"); err == nil {
		if v := strings.TrimSpace(string(out)); v != "" && !strings.Contains(v, " ") {
			return "rpm", v, nil
		}
	}
	return "", "", errors.New("passzit-server was not installed from a deb or rpm package: update it with install.sh or the release package")
}

// packageVersion is a deb version without its epoch and revision.
func packageVersion(v string) string {
	if _, after, ok := strings.Cut(v, ":"); ok {
		v = after
	}
	v, _, _ = strings.Cut(v, "-")
	return v
}

// installPackage installs the package file of version. The package
// database may already record that version while another program runs
// (a rollback that could only put the previous program back): then the
// package is installed again, not skipped as already installed, which
// would leave the old program and roll back on every attempt.
func (h *Helper) installPackage(ctx context.Context, format, version, pkg string) error {
	_, recorded, err := h.installedPackage(ctx)
	if err != nil {
		return err
	}
	// (the system may be installing its own updates just now: wait for it)
	var args []string
	switch {
	case format == "deb" && recorded == version:
		args = []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=120", "install", "-y", "-q", "--reinstall", pkg}
	case format == "deb":
		args = []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=120", "install", "-y", "-q", "--allow-downgrades", pkg}
	case recorded == version:
		args = []string{"dnf", "reinstall", "-y", "-q", pkg}
	case update.Newer(recorded, version):
		args = []string{"dnf", "downgrade", "-y", "-q", pkg}
	default:
		args = []string{"dnf", "install", "-y", "-q", pkg}
	}
	_, err = h.Run(ctx, args[0], args[1:]...)
	return err
}

// packageFile is where the package of a version is kept.
func packageFile(dir, version, format string) string {
	return filepath.Join(dir, "passzit-server-"+version+"."+format)
}

func fileExists(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode().IsRegular()
}

// prunePackages keeps the packages of the installed and the previous
// version (the one a later failed update rolls back to is the installed
// one; the previous one is kept for a manual return).
func (h *Helper) prunePackages(dir string, keep ...string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		n := e.Name()
		kept := false
		for _, v := range keep {
			if n == "passzit-server-"+v+".deb" || n == "passzit-server-"+v+".rpm" {
				kept = true
			}
		}
		if !kept {
			_ = os.Remove(filepath.Join(dir, n))
		}
	}
}

// prune keeps the three newest database backups and programs.
func (h *Helper) prune(dir string) {
	for _, prefix := range []string{"passzit-server-", "passzit-"} {
		ents, _ := os.ReadDir(dir)
		var names []string
		for _, e := range ents {
			n := e.Name()
			isProg := strings.HasPrefix(n, "passzit-server-")
			if strings.HasPrefix(n, prefix) && isProg == (prefix == "passzit-server-") {
				names = append(names, n)
			}
		}
		sort.Slice(names, func(i, j int) bool {
			a, _ := os.Stat(filepath.Join(dir, names[i]))
			b, _ := os.Stat(filepath.Join(dir, names[j]))
			return a != nil && b != nil && a.ModTime().After(b.ModTime())
		})
		for i, n := range names {
			if i >= 3 {
				_ = os.Remove(filepath.Join(dir, n))
			}
		}
	}
}

// healthy waits until the console of the new version answers.
func (h *Helper) healthy(ctx context.Context, version string) error {
	if h.Healthy != nil {
		return h.Healthy(ctx)
	}
	deadline := time.Now().Add(2 * time.Minute)
	var last error
	for time.Now().Before(deadline) {
		if info, err := ReadServerInfo(h.DataDir); err == nil && info.Version == version {
			last = ProbeConsole(ctx, h.DataDir, info)
			if last == nil {
				return nil
			}
		} else {
			last = errors.New("the new version did not start")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return fmt.Errorf("the console did not come back: %v", last)
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src) // #nosec G304 -- fixed paths
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode) // #nosec G302 G304 -- fixed paths, a program
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
