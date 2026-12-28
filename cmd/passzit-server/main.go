// passzit-server is the PassZit server: it stores the encrypted vaults of
// its users and serves the web vault, the console and the API of the
// browser extensions. It never sees a master password or a decrypted item.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"time"

	embeddedpostgres "github.com/fergusstrange/embedded-postgres"
	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit"
	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/backup"
	"github.com/max-zit/passzit/internal/helper"
	"github.com/max-zit/passzit/internal/logfile"
	"github.com/max-zit/passzit/internal/netacl"
	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/tlsutil"
	"github.com/max-zit/passzit/internal/web"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func defaultDataDir() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "PassZit")
		}
	}
	return "/var/lib/passzit"
}

// defaultDownloadsDir is where the packages put programs for download.
func defaultDownloadsDir() string {
	if runtime.GOOS == "windows" {
		if exe, err := os.Executable(); err == nil {
			return filepath.Join(filepath.Dir(exe), "downloads")
		}
		return ""
	}
	return "/usr/share/passzit/downloads"
}

func run() error {
	dataDir := flag.String("data-dir", env("PASSZIT_DATA", defaultDataDir()), "data directory (certificates, secret key, logs)")
	dbURL := flag.String("db", os.Getenv("PASSZIT_DB"), "PostgreSQL URL, e.g. postgres://passzit:…@localhost/passzit")
	devDB := flag.Bool("dev-embedded-db", false, "start a private PostgreSQL in the data directory (development, tests and demos only)")
	listen := flag.String("listen", "", "console address; overrides the saved setting (e.g. 127.0.0.1:8443)")
	downloads := flag.String("downloads-dir", env("PASSZIT_DOWNLOADS", defaultDownloadsDir()), "folder with programs users download (maxzit-launcher.exe)")
	devHTTP := flag.String("dev-http", "", "also serve the console over plain HTTP on this loopback address (development only)")
	devNo2FA := flag.Bool("dev-no-2fa", env("PASSZIT_TEST_NO_2FA", "") == "yes", "sign in without the second factor (test and demo servers only; PASSZIT_TEST_NO_2FA=yes in server.env does the same; shown as a warning on every page and audited)")
	resetACL := flag.Bool("reset-allowlist", false, "allow the console again from the private networks (10/8, 172.16/12, 192.168/16, fc00::/7), on all addresses of the server, and exit")
	certCmd := flag.String("certificate", "", "info: show the console certificate; self: use the self-signed one again (e.g. after a broken upload); then exit")
	unblock := flag.String("unblock-ip", "", "lift the sign-in block of an address (or \"all\") and exit")
	envFile := flag.String("env-file", "", "read the settings of this file (PASSZIT_DB and others, KEY=value) that the environment does not have, e.g. /etc/passzit/server.env")
	newKey := flag.Bool("new-secret-key", false, "make a new secret key although the server has users, and exit: only when secret.key is lost for good (two-factor sign-ins and saved passwords of the server must be set up again)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	showLicenses := flag.Bool("licenses", false, "print the license and the licenses of the built-in libraries and exit")
	runHelper := flag.Bool("helper", false, "root helper: handle a request of the console (updates, time zone, network) and exit; started by passzit-helper.service")
	resume := flag.Bool("resume", false, "with --helper: finish a rollback that did not end; started by passzit-rollback.service")
	restoreFile := flag.String("restore", "", "restore this backup file (database and data files) and exit; stop the server first")
	restorePass := flag.String("restore-passphrase-file", "", "file with the passphrase of the backup (or set PASSZIT_BACKUP_PASSPHRASE)")
	allowPlain := flag.Bool("allow-unencrypted", false, "with --restore: also restore a backup that is not encrypted (the console writes only encrypted ones; give no passphrase)")
	healthcheck := flag.Bool("healthcheck", false, "check that the console of this data directory answers and exit (the container's HEALTHCHECK)")
	setupToken := flag.Bool("setup-token", false, "print the setup token of a new server and exit")
	flag.Parse()
	if *envFile != "" {
		if err := loadEnvFile(*envFile); err != nil {
			return err
		}
		if *dbURL == "" {
			*dbURL = os.Getenv("PASSZIT_DB")
		}
	}

	if *showVersion {
		fmt.Println("passzit-server", version)
		return nil
	}
	if *showLicenses {
		fmt.Println(passzit.Notices())
		return nil
	}
	if *healthcheck {
		return checkHealth(*dataDir)
	}
	if *setupToken {
		b, err := os.ReadFile(filepath.Join(*dataDir, "setup-token.txt")) // #nosec G304 -- the server's own file
		if err != nil {
			return errors.New("no setup token: the server has users already, or it has not started yet")
		}
		fmt.Println(strings.TrimSpace(string(b)))
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *runHelper {
		// Its own log in a directory only root can write.
		out := io.Writer(os.Stdout)
		if lw, err := logfile.Open("/var/log/passzit-helper/helper.log", 0o644); err == nil {
			_ = os.Chmod("/var/log/passzit-helper", 0o755) // #nosec G302 -- the console reads it, only root writes
			defer lw.Close()
			out = io.MultiWriter(os.Stdout, lw)
		}
		hlog := slog.New(slog.NewTextHandler(out, nil))
		h := &helper.Helper{DataDir: *dataDir, CacheDir: "/var/cache/passzit", EnvFile: "/etc/passzit/server.env", Binary: "/usr/bin/passzit-server",
			Run: helper.RunCommand, Log: func(format string, args ...any) { hlog.Info(fmt.Sprintf(format, args...)) }}
		if *resume {
			return h.Resume(ctx)
		}
		return h.Handle(ctx)
	}

	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		return err
	}
	var logOut io.Writer = os.Stdout
	if lw, err := logfile.Open(filepath.Join(*dataDir, "logs", "server.log"), 0o600); err == nil {
		defer lw.Close()
		logOut = io.MultiWriter(os.Stdout, lw)
	}
	log := slog.New(slog.NewTextHandler(logOut, nil))

	if *devDB {
		pg, url, err := startEmbeddedDB(*dataDir)
		if err != nil {
			return fmt.Errorf("embedded database: %w", err)
		}
		defer pg.Stop()
		*dbURL = url
		log.Warn("using the embedded development database", "dir", filepath.Join(*dataDir, "pgdata"))
	}
	if *dbURL == "" {
		return errors.New("database URL required (--db or PASSZIT_DB)")
	}
	if *restoreFile != "" {
		return restoreBackup(ctx, *restoreFile, *restorePass, *dataDir, *dbURL, *allowPlain)
	}
	st, err := store.Open(ctx, *dbURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if *newKey {
		return newSecretKey(ctx, st, *dataDir)
	}
	key, created, err := secretKey(ctx, st, *dataDir)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	if err := st.UseSecretKey(key); err != nil {
		return err
	}
	if created {
		log.Warn("created a new secret key; back it up together with the database", "file", filepath.Join(*dataDir, store.SecretKeyFile))
	}

	switch {
	case *resetACL:
		if err := web.ResetMgmtAllowList(ctx, st); err != nil {
			return err
		}
		_ = st.Audit(ctx, "-", "local", "settings.network.reset", "settings", "console allow-list reset to the private networks, listening on all addresses, trusted proxies cleared, from the command line")
		fmt.Println("The console allows the private networks again, listens on all addresses of the server and trusts no reverse proxy. Restart the service if it is running.")
		return nil
	case *certCmd != "":
		out, err := web.CertificateCommand(ctx, st, *dataDir, *certCmd)
		if err != nil {
			return err
		}
		fmt.Println(out)
		return nil
	case *unblock != "":
		n, err := st.Unblock(ctx, *unblock)
		if err != nil {
			return err
		}
		_ = st.Audit(ctx, "-", "local", "login.unblock", "ip:"+*unblock, "sign-in block lifted from the command line")
		fmt.Printf("Lifted %d block(s).\n", n)
		return nil
	}

	srv, err := web.New(ctx, st, log)
	if err != nil {
		return err
	}
	srv.Version = version
	srv.DataDir = *dataDir
	srv.DownloadsDir = *downloads
	srv.Container = inContainer()
	srv.TrueNAS = onTrueNAS()
	if *devNo2FA {
		srv.DevNo2FA = true
		log.Warn("TEST MODE: two-factor sign-in is switched off (--dev-no-2fa); never use this on a production server")
		_ = st.Audit(ctx, "-", "local", "settings.2fa.off", "server", "server started with --dev-no-2fa: sign-in without the second factor")
	}
	net0, err := srv.Network(ctx)
	if err != nil {
		return err
	}
	if *listen != "" {
		net0.MgmtListen = *listen
	}
	if err := net0.Validate(); err != nil {
		return err
	}
	srv.RunningMgmt = net0.MgmtListen
	srv.ListenOverride = *listen != ""

	cert, err := tlsutil.LoadOrCreate(filepath.Join(*dataDir, "tls"), "console", "PassZit server", 5)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}

	if n, err := st.UserCount(ctx); err != nil {
		return err
	} else if n == 0 {
		tok := auth.RandomToken(18)
		p := filepath.Join(*dataDir, "setup-token.txt")
		if err := os.WriteFile(p, []byte(tok+"\n"), 0o600); err != nil {
			return err
		}
		srv.SetSetupToken(tok)
		srv.SetupTokenFile = p
		log.Warn("no users yet: open the web vault and finish the setup; the setup token is in the file", "file", p)
	}

	// the self-signed certificate, or the trusted one set under Settings → Certificate
	srv.Certs = web.NewCerts(*dataDir, cert, log)
	errc := make(chan error, 2)
	var servers []*http.Server
	raw, err := web.ListenConsole(ctx, net0.MgmtListen, *listen != "", srv.Container, log)
	if err != nil {
		return err
	}
	if !raw.OK() {
		srv.SetListening(net0.MgmtListen, raw.Addrs())
		web.ListenAudit(ctx, st, net0.MgmtListen, raw.Addrs(), false)
	}
	srv.ProbeKey = auth.RandomToken(24)
	l := tls.NewListener(&netacl.Listener{Listener: raw, List: srv.MgmtACL, Self: true, OnRefuse: func(remote string) {
		log.Debug("connection refused by allow-list", "remote", remote)
	}}, certConfig(srv.Certs))
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 120 * time.Second,
		IdleTimeout: 120 * time.Second, MaxHeaderBytes: 64 << 10, ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug)}
	servers = append(servers, hs)
	go func() { errc <- hs.Serve(l) }()
	log.Info("listening", "addr", raw.Addr().String())
	if *devHTTP != "" {
		a, ok := netacl.AddrOf(*devHTTP)
		if !ok || !a.IsLoopback() {
			return errors.New("--dev-http must be a loopback address such as 127.0.0.1:8080")
		}
		dh := &http.Server{Addr: *devHTTP, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, dh)
		go func() { errc <- dh.ListenAndServe() }()
		log.Warn("development HTTP console (no TLS)", "addr", *devHTTP)
	}
	tellHelper := func() {
		info := helper.ServerInfo{Version: version, MgmtListen: raw.Addrs()[0], ProbeKey: srv.ProbeKey}
		if err := helper.WriteServerInfo(*dataDir, info); err != nil {
			log.Warn("cannot write the server information for the helper", "err", err)
		}
	}
	tellHelper()
	log.Info("PassZit server started", "version", version)

	srv.StartCerts(ctx)
	if raw.OK() {
		srv.MailListening(ctx, net0.MgmtListen, nil, true)
	} else {
		srv.SetListening(net0.MgmtListen, raw.Addrs()) // (again: the certificates know the port now)
		told := raw.Addrs()
		go raw.Return(ctx,
			func(first bool) {
				if now := raw.Addrs(); len(now) > 0 && !slices.Equal(now, told) {
					told = now
					srv.SetListening(net0.MgmtListen, now)
					tellHelper()
				}
				if first {
					srv.MailListening(ctx, net0.MgmtListen, raw.Addrs(), false)
				}
			},
			func() {
				srv.SetListening("", raw.Addrs())
				tellHelper()
				web.ListenAudit(ctx, st, net0.MgmtListen, raw.Addrs(), true)
				srv.MailListening(ctx, net0.MgmtListen, nil, true)
			})
	}
	go srv.RunHousekeeping(ctx)
	if !*devDB {
		go srv.RunUpdates(ctx)
	}

	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	stop()
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, h := range servers {
		_ = h.Shutdown(shut)
	}
	log.Info("stopped")
	return nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// startEmbeddedDB runs PostgreSQL from the data directory on a fixed
// loopback port (development, tests and demos only). Its superuser has a
// random password kept in the data directory (pgpassword, 0600): other
// users of the machine can reach the loopback port too.
func startEmbeddedDB(dir string) (*embeddedpostgres.EmbeddedPostgres, string, error) {
	const port = 54349
	pass, saved, err := embeddedDBPassword(dir)
	if err != nil {
		return nil, "", err
	}
	// A database folder made before the password file had "postgres": it
	// starts with that once and gets the new password.
	_, verr := os.Stat(filepath.Join(dir, "pgdata", "PG_VERSION"))
	old := !saved && verr == nil
	start := pass
	if old {
		start = "postgres"
	} else if !saved {
		if err := saveEmbeddedDBPassword(dir, pass); err != nil {
			return nil, "", err
		}
	}
	pg := embeddedpostgres.NewDatabase(embeddedpostgres.DefaultConfig().Port(port).Password(start).
		DataPath(filepath.Join(dir, "pgdata")).RuntimePath(filepath.Join(dir, "pgrt")).
		BinariesPath(filepath.Join(dir, "pgbin")).Database("passzit").Logger(io.Discard))
	// A server that was killed (not stopped) leaves its PostgreSQL running;
	// stop that one first so a restart works.
	if _, err := os.Stat(filepath.Join(dir, "pgdata", "postmaster.pid")); err == nil {
		ctl := filepath.Join(dir, "pgbin", "bin", "pg_ctl")
		if runtime.GOOS == "windows" {
			ctl += ".exe"
		}
		_ = exec.Command(ctl, "stop", "-D", filepath.Join(dir, "pgdata"), "-m", "fast").Run() // #nosec G204 -- our own binary in the data directory
	}
	if err := pg.Start(); err != nil {
		return nil, "", err
	}
	url := func(p string) string {
		return fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/passzit?sslmode=disable", p, port)
	}
	if old {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		c, err := pgx.Connect(ctx, url(start))
		if err == nil {
			// the password is hex: nothing to quote
			_, err = c.Exec(ctx, "ALTER USER postgres PASSWORD '"+pass+"'")
			_ = c.Close(ctx)
		}
		if err == nil {
			err = saveEmbeddedDBPassword(dir, pass)
		}
		if err != nil {
			_ = pg.Stop()
			return nil, "", fmt.Errorf("setting a password: %w", err)
		}
	}
	return pg, url(pass), nil
}

// embeddedDBPassword reads the embedded database's password, or makes a
// new one (saved false).
func embeddedDBPassword(dir string) (pass string, saved bool, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "pgpassword")) // #nosec G304 -- our data directory
	switch {
	case err == nil:
		if p := strings.TrimSpace(string(b)); p != "" && strings.Trim(p, "0123456789abcdef") == "" {
			return p, true, nil
		}
		return "", false, errors.New("pgpassword in the data directory is not a password of this server")
	case !errors.Is(err, os.ErrNotExist):
		return "", false, err
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		return "", false, err
	}
	return hex.EncodeToString(raw), false, nil
}

func saveEmbeddedDBPassword(dir, pass string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "pgpassword.tmp")
	if err := os.WriteFile(tmp, []byte(pass+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "pgpassword"))
}

// restoreBackup puts a backup back (server stopped): the whole file is
// read and checked first, then the database in one transaction, then the
// data files. The server migrates to its own version when it starts.
func restoreBackup(ctx context.Context, file, passFile, dataDir, dbURL string, allowPlain bool) error {
	pass := os.Getenv("PASSZIT_BACKUP_PASSPHRASE")
	if passFile != "" {
		b, err := os.ReadFile(passFile) // #nosec G304 -- the administrator names the file
		if err != nil {
			return err
		}
		pass = strings.TrimRight(string(b), "\r\n")
	}
	if helper.RollbackUnfinished(dataDir) {
		fmt.Fprintln(os.Stderr, "NOTE: a rollback of an update may still be unfinished on this server; it would replace what you restore now. Stop it first (systemctl stop passzit-rollback.service), and when the restore worked, put its note away: mv /var/cache/passzit/rollback.json /var/cache/passzit/rollback.json.done")
	}
	f, err := os.Open(file) // #nosec G304 -- the administrator names the file
	if err != nil {
		return err
	}
	defer f.Close()
	// The console writes only encrypted backups: an unencrypted file is
	// restored only when asked for by name (someone who can write to the
	// backups folder could have put it there).
	head := make([]byte, 16)
	n, _ := io.ReadFull(f, head)
	if !backup.IsEncrypted(head[:n]) && pass == "" && !allowPlain {
		return errors.New("restore: this backup is not encrypted; restore it only if you made it yourself, with --allow-unencrypted")
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	m, err := backup.Restore(ctx, f, pass, dataDir, func(ctx context.Context, r io.Reader) error {
		return store.RestoreDump(ctx, dbURL, r)
	})
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	fmt.Printf("Restored the backup of %s (PassZit %s, %d files). Start the server now.\n",
		m.Created.Local().Format("2006-01-02 15:04"), m.ServerVersion, len(m.Files))
	return nil
}

// loadEnvFile sets what a file like /etc/passzit/server.env has and the
// environment does not. A shell that reads the file itself (". server.env")
// trips over an & or $ in the database address.
func loadEnvFile(path string) error {
	vars, err := helper.ReadEnvFile(path)
	if err != nil {
		return err
	}
	for k, v := range vars {
		if os.Getenv(k) == "" {
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// secretKey reads the server's secret key, or makes the one of a new server.
// On a server with users a missing key is an error: with another one no
// authenticator code would fit any more, and the backups from then on would
// hold the wrong key.
func secretKey(ctx context.Context, st *store.Store, dataDir string) (key []byte, created bool, err error) {
	p := filepath.Join(dataDir, store.SecretKeyFile)
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		n, err := st.UserCount(ctx)
		if err != nil {
			return nil, false, err
		}
		if n > 0 {
			return nil, false, fmt.Errorf("%s is missing, but the server has users. Put the file back from a backup (or check that the data directory is the right one). Only if it is lost for good, make a new one: %s", p, newKeyCommand(dataDir))
		}
	}
	return store.LoadOrCreateSecretKey(dataDir)
}

// newKeyCommand is the command that makes a new key as the user the server
// runs as: a key made by root could not be read by the server.
func newKeyCommand(dataDir string) string {
	if inContainer() {
		return "run the container once with the option --new-secret-key"
	}
	return "sudo runuser -u passzit -- passzit-server --env-file /etc/passzit/server.env --data-dir " + dataDir + " --new-secret-key"
}

// newSecretKey serves --new-secret-key: it never replaces a key.
func newSecretKey(ctx context.Context, st *store.Store, dataDir string) error {
	if os.Geteuid() == 0 && !inContainer() {
		return errors.New("--new-secret-key: not as root, the server could not read the key. Run: " + newKeyCommand(dataDir))
	}
	_, created, err := store.LoadOrCreateSecretKey(dataDir)
	if err != nil {
		return fmt.Errorf("secret key: %w", err)
	}
	p := filepath.Join(dataDir, store.SecretKeyFile)
	if !created {
		return fmt.Errorf("%s is there; nothing was changed", p)
	}
	_ = st.Audit(ctx, "-", "local", "server.secret-key", "server", "new secret key made from the command line")
	fmt.Println("Made a new secret key in " + p + ". Start the server now. Two-factor sign-ins and the saved passwords of the server must be set up again.")
	return nil
}

// certConfig is the console's TLS configuration with the certificate of
// the moment (self-signed or trusted, switched without a restart).
func certConfig(c *web.Certs) *tls.Config {
	cfg := tlsutil.ServerConfig(tls.Certificate{})
	cfg.Certificates = nil
	cfg.GetCertificate = c.GetCertificate
	return cfg
}
