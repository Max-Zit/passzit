package helper

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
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
	if h.rollbackPending() {
		return fail("the rollback of the last update is not finished; see /var/log/passzit-helper/helper.log")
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
	// Before the console stops: could a failed update be taken back?
	for _, prog := range []string{"pg_dump", "pg_restore", "psql"} {
		if _, err := h.Run(ctx, prog, "--version"); err != nil {
			return fail("%s does not run (package postgresql-client): %v", prog, err)
		}
	}
	check, rehearse := checkDependants, h.rehearseRestore
	if h.Dump != nil { // tests
		check, rehearse = h.Check, h.Rehearse
	}
	if check != nil {
		if err := check(ctx, env["PASSZIT_DB"]); err != nil {
			return fail("%v", err)
		}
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
	dumpFn := h.dumpDB
	if h.Dump != nil {
		dumpFn = h.Dump
	}
	if err := dumpFn(ctx, env["PASSZIT_DB"], dump); err != nil {
		return fail("database backup failed, nothing was changed: %v", err)
	}
	prevBin := filepath.Join(bdir, "passzit-server-"+installed)
	if err := copyFile(h.path(h.Binary), prevBin, 0o700); err != nil {
		return fail("cannot keep the current program, nothing was changed: %v", err)
	}
	if rehearse != nil {
		if err := rehearse(ctx, env["PASSZIT_DB"], dump); err != nil {
			return fail("a failed update could not be taken back, nothing was changed: %v", err)
		}
	}
	// The note of a rollback is written now: when the disk is full later, a
	// new name for it is enough (rollback).
	job := rollbackJob{Version: installed, Failed: req.Version, Cause: "the update was interrupted", Format: format, Program: prevBin, Dump: dump, Started: time.Now().UTC()}
	for n := range h.before {
		job.Before = append(job.Before, n)
	}
	sort.Strings(job.Before)
	if err := h.saveNote(h.preparedPath(), job); err != nil {
		return fail("cannot prepare a rollback, nothing was changed: %v", err)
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
		_ = os.Remove(h.preparedPath())
		h.prunePackages(pkgDir, req.Version, installed)
		res.Status, res.Message = "done", "PassZit "+req.Version+" is installed"
		if h.held {
			res.Message += " (the package is on hold: apt-mark hold)"
		}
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
	job.Cause = ierr.Error()
	rerr := h.rollback(ctx, job)
	res.Status, res.Message = job.outcome(rerr)
	if errors.Is(rerr, errNoNote) {
		// nothing was taken away: the new program and its database fit
		_, _ = h.Run(ctx, "systemctl", "start", "passzit-server")
		return res
	}
	if rerr != nil {
		// Not started: it would run on an empty or half-changed database.
		res.resume = true
		return res
	}

	_, _ = h.Run(ctx, "systemctl", "start", "passzit-server")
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

// env reads the console's configuration file.
func (h *Helper) env() map[string]string {
	m, _ := ReadEnvFile(h.path(h.EnvFile))
	return m
}

// ReadEnvFile reads KEY=value lines (a systemd EnvironmentFile such as
// /etc/passzit/server.env). The map is never nil.
func ReadEnvFile(path string) (map[string]string, error) {
	out := map[string]string{}
	f, err := os.Open(path) // #nosec G304 -- the console's configuration
	if err != nil {
		return out, err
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
	return out, sc.Err()
}

// pgVars are the connection parameters of a PostgreSQL URL that pg_dump and
// pg_restore take from the environment.
var pgVars = map[string]string{
	"host": "PGHOST", "port": "PGPORT", "user": "PGUSER", "password": "PGPASSWORD", "dbname": "PGDATABASE", "database": "PGDATABASE",
	"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "sslsni": "PGSSLSNI",
	"sslcrl": "PGSSLCRL", "sslnegotiation": "PGSSLNEGOTIATION", "channel_binding": "PGCHANNELBINDING", "gssencmode": "PGGSSENCMODE",
	"krbsrvname": "PGKRBSRVNAME", "options": "PGOPTIONS", "connect_timeout": "PGCONNECT_TIMEOUT", "target_session_attrs": "PGTARGETSESSIONATTRS",
	"passfile": "PGPASSFILE",
}

// pgEnv turns a postgres:// URL into libpq variables, so the password is
// not on a command line (other users can read those).
func pgEnv(dbURL string) ([]string, error) {
	u, err := url.Parse(dbURL)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("PASSZIT_DB is not a postgres:// URL") // (without the URL: it holds the password)
	}
	port := u.Port()
	if port == "" {
		port = "5432"
	}
	pass, _ := u.User.Password()
	v := map[string]string{"PGHOST": u.Hostname(), "PGPORT": port, "PGUSER": u.User.Username(), "PGPASSWORD": pass,
		"PGDATABASE": strings.TrimPrefix(u.Path, "/")}
	for k, vals := range u.Query() {
		if name := pgVars[k]; name != "" && len(vals) > 0 && vals[len(vals)-1] != "" {
			v[name] = vals[len(vals)-1]
		}
	}
	env := []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	for k, x := range v {
		env = append(env, k+"="+x)
	}
	sort.Strings(env)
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
		return fmt.Errorf("pg_dump: %v: %s", err, pgError(string(out)))
	}
	return os.Chmod(path, 0o600)
}

// pgError is what the PostgreSQL programs say went wrong; the statement they
// print after it does not help.
func pgError(out string) string {
	var errs []string
	for l := range strings.Lines(out) {
		if l = strings.TrimSpace(l); strings.Contains(l, "error: ") {
			errs = append(errs, l)
		}
	}
	if len(errs) == 0 {
		return lastLines(out, 3)
	}
	return lastLines(strings.Join(errs, "\n"), 3)
}

// installedPackage tells how passzit-server was installed (deb or rpm) and
// which version the package database records for it.
func (h *Helper) installedPackage(ctx context.Context) (format, version string, err error) {
	if out, err := h.Run(ctx, "dpkg-query", "-W", "-f=${Status} ${Version}", "passzit-server"); err == nil {
		// "install ok installed 0.9.12"; an interrupted dpkg run leaves
		// "install ok half-configured 0.9.12" or "install reinstreq
		// half-installed 0.9.12": still installed from this package, and
		// installPackage finishes it first
		if f := strings.Fields(string(out)); len(f) == 4 && (f[0] == "install" || f[0] == "hold") && f[2] != "config-files" && f[2] != "not-installed" {
			h.unfinished = f[2] != "installed"
			h.held = f[0] == "hold"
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
	if format == "deb" && h.unfinished {
		h.configurePending(ctx)
	}
	// (the system may be installing its own updates just now: wait for it)
	var args []string
	switch {
	case format == "deb" && recorded == version:
		args = append(h.aptInstall(), "--reinstall", pkg)
	case format == "deb":
		args = append(h.aptInstall(), "--allow-downgrades", pkg)
	case recorded == version:
		args = []string{"dnf", "reinstall", "-y", "-q", pkg}
	case update.Newer(recorded, version):
		args = []string{"dnf", "downgrade", "-y", "-q", pkg}
	default:
		args = []string{"dnf", "install", "-y", "-q", pkg}
	}
	out, err := h.Run(ctx, args[0], args[1:]...)
	if err != nil && format == "deb" && strings.Contains(string(out)+err.Error(), "dpkg --configure -a") {
		// another package was left half-configured: apt refuses everything until then
		h.configurePending(ctx)
		_, err = h.Run(ctx, args[0], args[1:]...)
	}
	return err
}

// aptInstall is apt without questions. A configuration file the server has
// changed (/etc/passzit/server.env on every one) stays as it is: dpkg would
// otherwise ask, find nobody and stop in the middle.
func (h *Helper) aptInstall() []string {
	args := []string{"env", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=120",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold", "install", "-y", "-q"}
	if h.held {
		// apt-mark hold keeps apt upgrade away from it; this update was asked
		// for by name. It stays on hold.
		args = append(args, "--allow-change-held-packages")
	}
	return args
}

// configurePending finishes what an interrupted dpkg run left behind.
func (h *Helper) configurePending(ctx context.Context) {
	h.logf("finishing an interrupted package installation")
	if _, err := h.Run(ctx, "env", "DEBIAN_FRONTEND=noninteractive", "dpkg", "--force-confdef", "--force-confold", "--configure", "-a"); err != nil {
		h.logf("dpkg --configure -a: %v", err)
	}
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
