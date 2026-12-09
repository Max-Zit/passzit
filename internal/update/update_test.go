package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func signed(t *testing.T, m Manifest) ([]byte, []byte, string) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := json.Marshal(m)
	return raw, Sign(raw, priv), base64.StdEncoding.EncodeToString(pub)
}

func TestVerify(t *testing.T) {
	m := Manifest{Product: "passzit", Version: "0.3.0", Files: []File{{Name: "passzit-server_0.3.0_amd64.deb", SHA256: strings.Repeat("a", 64), Kind: "server", Format: "deb"}}}
	raw, sig, key := signed(t, m)
	got, err := Verify(raw, sig, []string{key})
	if err != nil || got.Version != "0.3.0" || got.Find("server", "deb", "") == nil {
		t.Fatalf("good manifest: %v", err)
	}
	if _, err := Verify(append(raw, ' '), sig, []string{key}); err == nil {
		t.Fatal("changed manifest accepted")
	}
	_, _, other := signed(t, m)
	if _, err := Verify(raw, sig, []string{other}); err == nil {
		t.Fatal("manifest of another key accepted")
	}
	for _, bad := range []Manifest{
		{Product: "backupzit", Version: "0.3.0"},
		{Product: "passzit", Version: "0.3.0; rm -rf /"},
		{Product: "passzit", Version: "0.3.0", Files: []File{{Name: "../evil.deb", SHA256: strings.Repeat("a", 64)}}},
	} {
		raw, sig, key := signed(t, bad)
		if _, err := Verify(raw, sig, []string{key}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// VerifyProduct checks the release of another MaxZit product (the MaxZit
// Launcher in the WatchZit release); a PassZit release does not pass as one.
func TestVerifyProduct(t *testing.T) {
	raw, sig, key := signed(t, Manifest{Product: "watchzit", Version: "1.9.0", Files: []File{{Name: "maxzit-launcher-1.9.0-windows-amd64.exe", SHA256: strings.Repeat("b", 64)}}})
	if m, err := VerifyProduct(raw, sig, []string{key}, "watchzit"); err != nil || m.Files[0].Name != "maxzit-launcher-1.9.0-windows-amd64.exe" {
		t.Fatalf("WatchZit manifest: %v", err)
	}
	if _, err := Verify(raw, sig, []string{key}); err == nil {
		t.Fatal("a WatchZit manifest passed as a PassZit release")
	}
	raw, sig, key = signed(t, Manifest{Product: "passzit", Version: "0.9.11"})
	if _, err := VerifyProduct(raw, sig, []string{key}, "watchzit"); err == nil {
		t.Fatal("a PassZit manifest passed as a WatchZit release")
	}
}

func TestValidVersion(t *testing.T) {
	for v, ok := range map[string]bool{"0.9.11": true, "10.0.0": true, "0.9": false, "0.9.11-rc1": false, "0.9.11/../x": false, "": false} {
		if ValidVersion(v) != ok {
			t.Errorf("ValidVersion(%q) = %v", v, !ok)
		}
	}
}

func TestFetchAndDownload(t *testing.T) {
	pkg := []byte("package bytes")
	h := sha256.Sum256(pkg)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := Manifest{Product: "passzit", Version: "0.4.0", Files: []File{{Name: "passzit-server_0.4.0_amd64.deb", SHA256: hex.EncodeToString(h[:]), Size: int64(len(pkg)), Kind: "server", Format: "deb"}}}
	raw, _ := json.Marshal(m)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifest.json"):
			_, _ = w.Write(raw)
		case strings.HasSuffix(r.URL.Path, "/manifest.json.sig"):
			_, _ = w.Write(Sign(raw, priv))
		case strings.HasSuffix(r.URL.Path, ".deb"):
			if strings.Contains(r.URL.Path, "bad") {
				_, _ = w.Write([]byte("tampered"))
				return
			}
			_, _ = w.Write(pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	old := TrustedKeys
	TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	defer func() { TrustedKeys = old }()
	got, _, _, err := Fetch(context.Background(), srv.Client(), srv.URL, "")
	if err != nil || got.Version != "0.4.0" {
		t.Fatalf("fetch: %v", err)
	}
	dst := filepath.Join(t.TempDir(), "pkg.deb")
	if err := Download(context.Background(), srv.Client(), srv.URL, "", got.Files[0], dst); err != nil {
		t.Fatalf("download: %v", err)
	}
	if b, _ := os.ReadFile(dst); string(b) != string(pkg) {
		t.Fatal("wrong content")
	}
	bad := got.Files[0]
	bad.Name = "bad.deb"
	if err := Download(context.Background(), srv.Client(), srv.URL, "", bad, dst); err == nil {
		t.Fatal("tampered package accepted")
	}
	if _, err := os.Stat(dst); err == nil {
		t.Fatal("tampered package left on disk")
	}
}

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.3.0", "0.2.34", true}, {"0.2.34", "0.3.0", false}, {"1.0.0", "1.0.0", false}, {"0.2.10", "0.2.9", true}, {"0.3.0", "0.3.0-dev", false}} {
		if Newer(c.a, c.b) != c.want {
			t.Errorf("Newer(%s, %s)", c.a, c.b)
		}
	}
}

func TestChannels(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := TrustedKeys
	TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	defer func() { TrustedKeys = old }()
	dir := t.TempDir()
	put := func(sub, v string) {
		d := filepath.Join(dir, sub)
		_ = os.MkdirAll(d, 0o700)
		raw, _ := json.Marshal(Manifest{Product: "passzit", Version: v})
		_ = os.WriteFile(filepath.Join(d, "manifest.json"), raw, 0o600)
		_ = os.WriteFile(filepath.Join(d, "manifest.json.sig"), Sign(raw, priv), 0o600)
	}
	src := "file://" + filepath.ToSlash(dir)
	put("", "0.5.0")
	ctx := context.Background()
	for _, c := range []struct{ channel, want string }{{ChannelStable, "0.5.0"}, {ChannelTesting, "0.5.0"}} {
		if m, err := Latest(ctx, http.DefaultClient, src, c.channel); err != nil || m.Version != c.want {
			t.Fatalf("no candidates, %s: %v %v", c.channel, m, err)
		}
	}
	put("testing", "0.5.1")
	if m, _ := Latest(ctx, http.DefaultClient, src, ChannelStable); m.Version != "0.5.0" {
		t.Fatalf("stable offers %s", m.Version)
	}
	if m, _ := Latest(ctx, http.DefaultClient, src, ChannelTesting); m.Version != "0.5.1" {
		t.Fatalf("testing offers %s", m.Version)
	}
	// a stable release newer than the candidate wins on testing too
	put("", "0.6.0")
	if m, _ := Latest(ctx, http.DefaultClient, src, ChannelTesting); m.Version != "0.6.0" {
		t.Fatalf("testing offers %s after 0.6.0", m.Version)
	}
}
