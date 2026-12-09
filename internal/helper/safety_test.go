package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/testdb"
	"github.com/max-zit/passzit/internal/tlsutil"
	"github.com/max-zit/passzit/internal/update"
)

// The helper directory belongs to the console user: a link in its place
// must not make root write elsewhere.
func TestHelperDirLinkRefused(t *testing.T) {
	h, fs := newHelper(t)
	elsewhere := filepath.Join(h.Root, "etc")
	_ = os.MkdirAll(h.DataDir, 0o700)
	if err := os.Symlink(elsewhere, h.dir()); err != nil {
		t.Skip("no symbolic links here:", err)
	}
	_ = os.WriteFile(filepath.Join(elsewhere, RequestFile), []byte(`{"action":"restart"}`), 0o600)
	if err := h.Handle(context.Background()); err == nil {
		t.Fatal("handled a request in a linked helper directory")
	}
	if _, err := os.Stat(filepath.Join(elsewhere, ResultFile)); err == nil || fs.ran("systemctl") {
		t.Fatal("wrote a result through the link or acted on the request")
	}
}

// A request that is not a regular file (a directory here; a FIFO in
// safety_unix_test.go) is refused and removed.
func TestRequestNotARegularFile(t *testing.T) {
	h, fs := newHelper(t)
	_ = os.MkdirAll(filepath.Join(h.dir(), RequestFile), 0o700)
	if err := h.Handle(context.Background()); err == nil {
		t.Fatal("handled a directory as the request")
	}
	if fs.ran("systemctl") || Pending(h.DataDir) {
		t.Fatal("acted on it, or left it")
	}
}

// The requested version is checked before it goes into a download address.
func TestUpdateVersionChecked(t *testing.T) {
	h, fs := newHelper(t)
	var reads atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		http.NotFound(w, r)
	}))
	defer src.Close()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_UPDATE_SOURCE="+src.URL+"\n"), 0o600)
	for _, v := range []string{"9.9.9/../../evil", "9.9.9?x=1", "10.0", ""} {
		if r := h.submit(t, Request{Action: ActionUpdate, Version: v}); r.Status != "failed" || !strings.Contains(r.Message, "not a version") {
			t.Fatalf("%q: %+v", v, r)
		}
	}
	if reads.Load() != 0 || fs.ran("apt-get") {
		t.Fatal("fetched or installed something")
	}
}

// A mirror keeps release candidates under testing/: an update found on the
// testing channel is fetched from there.
func TestUpdateFromMirrorTesting(t *testing.T) {
	h, fs := newHelper(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	defer func() { update.TrustedKeys = old }()
	pkg := []byte("candidate package")
	sum := sha256.Sum256(pkg)
	name := "passzit-server_0.5.0_" + runtime.GOARCH + ".deb"
	m := update.Manifest{Product: "passzit", Version: "0.5.0", Files: []update.File{{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg)), Kind: "server", Format: "deb", Platform: "linux-" + runtime.GOARCH}}}
	raw, _ := json.Marshal(m)
	stable, _ := json.Marshal(update.Manifest{Product: "passzit", Version: "0.4.0"})
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/testing/manifest.json":
			_, _ = w.Write(raw)
		case "/testing/manifest.json.sig":
			_, _ = w.Write(update.Sign(raw, priv))
		case "/testing/" + name:
			_, _ = w.Write(pkg)
		case "/manifest.json":
			_, _ = w.Write(stable)
		case "/manifest.json.sig":
			_, _ = w.Write(update.Sign(stable, priv))
		default:
			http.NotFound(w, r)
		}
	}))
	defer src.Close()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/passzit/server.env"), []byte("PASSZIT_DB=postgres://cz:pw@localhost/cz\nPASSZIT_UPDATE_SOURCE="+src.URL+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.5.0", Channel: update.ChannelTesting}); r.Status != "done" || !fs.ran("apt-get install") {
		t.Fatalf("candidate from the mirror: %+v", r)
	}
	// the stable channel does not look there
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.5.0"}); r.Status != "failed" {
		t.Fatalf("stable channel installed a candidate: %+v", r)
	}
}

func TestProbeHost(t *testing.T) {
	for in, want := range map[string]string{"": "127.0.0.1", "0.0.0.0": "127.0.0.1", "::": "::1", "192.168.1.20": "192.168.1.20", "127.0.0.1": "127.0.0.1"} {
		if got := probeHost(in); got != want {
			t.Errorf("probeHost(%q) = %q, want %q", in, got, want)
		}
	}
}

// ProbeConsole trusts only the console's own certificate and reaches a
// console on the address it listens on.
func TestProbeConsole(t *testing.T) {
	data := t.TempDir()
	certPEM, keyPEM, err := tlsutil.SelfSigned("PassZit server", 1)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := tls.X509KeyPair(certPEM, keyPEM)
	_ = os.MkdirAll(filepath.Join(data, "tls"), 0o700)
	_ = os.WriteFile(filepath.Join(data, "tls", "console.crt"), certPEM, 0o600)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{kp}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	ctx := context.Background()
	for _, listen := range []string{"127.0.0.1:" + port, "0.0.0.0:" + port, ":" + port} {
		if err := ProbeConsole(ctx, data, ServerInfo{MgmtListen: listen}); err != nil {
			t.Fatalf("%s: %v", listen, err)
		}
	}
	// another certificate than the console's own: refused
	other, _, _ := tlsutil.SelfSigned("someone else", 1)
	_ = os.WriteFile(filepath.Join(data, "tls", "console.crt"), other, 0o600)
	if err := ProbeConsole(ctx, data, ServerInfo{MgmtListen: "127.0.0.1:" + port}); err == nil {
		t.Fatal("accepted a certificate that is not the console's")
	}
}

// IsAppliance trusts only root's marker in /etc/passzit, never one in the
// data directory (the console user writes there) and never a link.
func TestApplianceMarker(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "var/lib/passzit"), 0o700)
	_ = os.WriteFile(filepath.Join(root, "var/lib/passzit/.appliance"), nil, 0o600)
	_ = os.MkdirAll(filepath.Join(root, "etc/passzit"), 0o755)
	if IsAppliance(root) {
		t.Fatal("the old marker in the data directory counts")
	}
	if err := os.Symlink(filepath.Join(root, "var/lib/passzit/.appliance"), filepath.Join(root, ApplianceMarker)); err == nil {
		if IsAppliance(root) {
			t.Fatal("a link as the marker counts")
		}
		_ = os.Remove(filepath.Join(root, ApplianceMarker))
	}
	_ = os.WriteFile(filepath.Join(root, ApplianceMarker), nil, 0o644)
	if !IsAppliance(root) {
		t.Fatal("the marker is not seen")
	}
}

// resetSchema leaves nothing of a failed newer version behind, so the
// rollback's restore does not stop at "already exists" later.
func TestResetSchema(t *testing.T) {
	ctx := context.Background()
	dbURL := testdb.URL(t)
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	count := func(c *pgx.Conn) int {
		t.Helper()
		var n int
		if err := c.QueryRow(ctx, `SELECT count(*) FROM pg_class r JOIN pg_namespace n ON n.oid = r.relnamespace WHERE n.nspname = 'public' AND r.relkind IN ('r','v','S')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if _, err := c.Exec(ctx, `CREATE TABLE schema_migrations(version int); CREATE TABLE from_new_version(id serial PRIMARY KEY); CREATE VIEW v AS SELECT 1 AS one`); err != nil {
		t.Fatal(err)
	}
	if err := resetSchema(ctx, dbURL); err != nil {
		t.Fatal(err)
	}
	if n := count(c); n != 0 {
		t.Fatalf("%d objects left in public", n)
	}
	if _, err := c.Exec(ctx, `CREATE TABLE from_new_version(id int)`); err != nil {
		t.Fatalf("the schema cannot be used again: %v", err)
	}

	// A user that does not own the schema: its own tables go, others stay.
	u, _ := url.Parse(dbURL)
	role := "r" + strings.TrimPrefix(u.Path, "/")
	if _, err := c.Exec(ctx, `CREATE ROLE `+role+` LOGIN PASSWORD 'pw-of-role'; GRANT CREATE, USAGE ON SCHEMA public TO `+role+`; CREATE TABLE not_mine(id int)`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = c.Exec(ctx, `DROP OWNED BY `+role+`; DROP ROLE `+role) }()
	u.User = url.UserPassword(role, "pw-of-role")
	rc, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rc.Exec(ctx, `CREATE TABLE mine(id serial PRIMARY KEY); CREATE TABLE mine2(id int)`); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close(ctx)
	if err := resetSchema(ctx, u.String()); err != nil {
		t.Fatal(err)
	}
	var names []string
	rows, _ := c.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY 1`)
	names, _ = pgx.CollectRows(rows, pgx.RowTo[string])
	if strings.Join(names, ",") != "from_new_version,not_mine" {
		t.Fatalf("tables after the reset by a non-owner: %v", names)
	}
}
