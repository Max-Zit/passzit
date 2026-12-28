package web

import (
	"context"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"rsc.io/qr"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

func b32(s string) string { return base32.StdEncoding.EncodeToString([]byte(s)) }

// browserPath finds a Chromium-based browser for the JavaScript tests
// (PASSZIT_BROWSER overrides).
func browserPath() string {
	if p := os.Getenv("PASSZIT_BROWSER"); p != "" {
		return p
	}
	var list []string
	switch runtime.GOOS {
	case "windows":
		list = []string{`C:\Program Files\Google\Chrome\Application\chrome.exe`, `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`}
	case "darwin":
		list = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"}
	default:
		list = []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"}
	}
	for _, p := range list {
		if filepath.IsAbs(p) {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		} else if q, err := exec.LookPath(p); err == nil {
			return q
		}
	}
	return ""
}

// qrText is the authenticator key the browser test reads from a QR code.
const qrText = "otpauth://totp/PassZit:ana@example.com?secret=JBSWY3DPEHPK3PXP&issuer=PassZit"

// TestJavaScriptCrypto runs the browser crypto (static/pz/crypto.js, the
// Argon2id WebAssembly module and the generator) in a headless browser and
// checks it against the Go reference: the same vectors, and values made on
// one side opened on the other.
func TestJavaScriptCrypto(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := fs.Stat(staticFS, "static/pz/argon2.wasm"); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	v := vaultcrypto.Vectors
	key, _ := hex.DecodeString(v.KeyHex)
	goSealed, _ := vaultcrypto.Seal(key, []byte("from go"), v.AAD)
	pub, priv, err := vaultcrypto.NewKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	goSealedTo, _ := vaultcrypto.SealTo(pub, []byte("sealed by go"), "x")
	rraw := vaultcrypto.Random(20)
	rtext := vaultcrypto.FormatRecoveryKey(vaultcrypto.Random(20))
	rparsed, _ := vaultcrypto.ParseRecoveryKey(rtext)
	c := map[string]any{"password": v.Password, "salt": v.SaltHex, "kdf": v.KDF, "key": v.KeyHex, "nonce": v.NonceHex, "aad": v.AAD, "plain": v.Plain,
		"goSealed": goSealed, "pub": vaultcrypto.B64.EncodeToString(pub), "priv": vaultcrypto.B64.EncodeToString(priv), "goSealedTo": goSealedTo,
		"recoveryRaw": hex.EncodeToString(rraw), "recoveryText": rtext,
		"totp": [][]string{{"SHA1", b32("12345678901234567890"), "94287082"}, {"SHA256", b32("12345678901234567890123456789012"), "46119246"},
			{"SHA512", b32("1234567890123456789012345678901234567890123456789012345678901234"), "90693936"}}}

	sub, _ := fs.Sub(staticFS, "static")
	mux := http.NewServeMux()
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.FS(sub))))
	mux.Handle("/ext/", http.StripPrefix("/ext/", http.FileServer(http.Dir(filepath.Join("..", "..", "extension", "src")))))
	mux.Handle("/ext/test/", http.StripPrefix("/ext/test/", http.FileServer(http.Dir(filepath.Join("..", "..", "extension", "test")))))
	mux.HandleFunc("/case.json", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(c) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><pre id="result">running</pre><script>addEventListener("error", (e) => { if (/SyntaxError/.test(e.message)) fetch("/result", { method: "POST", body: JSON.stringify({ error: e.message + " line " + e.lineno }) }); })</script><script type="module" src="/jstest.js"></script>`))
	})
	result := make(chan []byte, 1)
	mux.HandleFunc("/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		select {
		case result <- b:
		default:
		}
	})
	mux.HandleFunc("/qr.png", func(w http.ResponseWriter, r *http.Request) {
		q, _ := qr.Encode(qrText, qr.M)
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(q.PNG())
	})
	mux.HandleFunc("/jstest.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", "jstest.js"))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// Chrome's helper processes may still write into the profile after it
	// exits: the profile is removed on a best-effort basis.
	profile, err := os.MkdirTemp("", "pzbrowser")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { time.Sleep(500 * time.Millisecond); _ = os.RemoveAll(profile) }()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
		"--user-data-dir="+profile, ts.URL+"/") // #nosec G204 -- the test's own browser and server
	if err := cmd.Start(); err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var raw []byte
	select {
	case raw = <-result:
	case <-ctx.Done():
		t.Fatal("the browser did not report in time")
	}
	var got struct {
		Master, Auth, Wrap, PBKDF2, Sealed  string
		GoOpen, GoOpenSealed, WrongAAD      string
		JSSealedTo                          string `json:"jsSealedTo"`
		FileSealed                          string `json:"fileSealed"`
		FileRoundTrip                       bool   `json:"fileRoundTrip"`
		Send1, Send2                        bool
		QR                                  string `json:"qr"`
		DocClean                            string `json:"docClean"`
		Recovery, RecoveryParsed            string
		Fingerprint                         string
		AccountRoundTrip                    bool
		OwnPublicKey, KDFOrder, SafeTypes   bool
		OtherPublicKey                      string
		ShortSalt                           string
		Account                             map[string]string
		GenPassword, GenPhrase, Uniform, UU bool
		UUID                                bool `json:"uuid"`
		Sites, Matches, Imports, TOTP       []string
		FuzzImports                         []string `json:"fuzzImports"`
		Syntax                              []string
		SSH                                 struct{ PrivateKey, PublicKey, Fingerprint string }
		Error                               string
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("result %q: %v", raw, err)
	}
	if got.Error != "" {
		t.Fatalf("browser error: %s", got.Error)
	}
	check := func(name, have, want string) {
		if have != want {
			t.Errorf("%s: browser %q, Go %q", name, have, want)
		}
	}
	check("master key", got.Master, v.MasterHex)
	check("auth key", got.Auth, v.AuthHex)
	check("wrap key", got.Wrap, v.Wrap)
	check("pbkdf2", got.PBKDF2, v.PBKDF2Master)
	check("sealed", got.Sealed, v.Sealed)
	check("open Go value", got.GoOpen, "from go")
	check("open Go sealed-to", got.GoOpenSealed, "sealed by go")
	check("wrong AAD", got.WrongAAD, "DecryptError")
	check("recovery format", got.Recovery, vaultcrypto.FormatRecoveryKey(rraw))
	check("recovery parse", got.RecoveryParsed, hex.EncodeToString(rparsed))
	check("fingerprint", got.Fingerprint, vaultcrypto.Fingerprint(pub))
	if p, err := vaultcrypto.OpenSealed(priv, got.JSSealedTo, "y"); err != nil || string(p) != "from javascript" {
		t.Errorf("Go cannot open the browser's sealed value: %q %v", p, err)
	}
	if p, err := vaultcrypto.Open(key, got.FileSealed, vaultcrypto.AADFile("f-1")); err != nil || string(p) != "file from javascript" || !got.FileRoundTrip {
		t.Errorf("browser file does not open in Go: %q %v", p, err)
	}
	// an account made in the browser opens in Go with the same password
	salt, _ := vaultcrypto.B64.DecodeString(got.Account["salt"])
	mk, _ := vaultcrypto.MasterKey("p\u00e4ssw\u00f6rd-Test-123", salt, vaultcrypto.KDF{Alg: "argon2id", M: 19456, T: 2, P: 1})
	ak, err := vaultcrypto.Open(vaultcrypto.Derive(mk, vaultcrypto.InfoWrap), got.Account["wrapped_account_key"], vaultcrypto.AADAccountKey())
	if err != nil || vaultcrypto.B64.EncodeToString(ak) != got.Account["account_key"] || vaultcrypto.B64.EncodeToString(vaultcrypto.Derive(mk, vaultcrypto.InfoAuth)) != got.Account["auth"] {
		t.Errorf("browser account does not open in Go: %v", err)
	}
	if len(got.Syntax) > 0 {
		t.Errorf("scripts that do not parse: %v", got.Syntax)
	}
	if len(got.TOTP) > 0 {
		t.Errorf("TOTP: %v", got.TOTP)
	}
	if k, err := ssh.ParseRawPrivateKey([]byte(got.SSH.PrivateKey)); err != nil {
		t.Errorf("browser SSH key does not parse: %v", err)
	} else if signer, err := ssh.NewSignerFromKey(k); err != nil {
		t.Errorf("SSH signer: %v", err)
	} else if pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))); !strings.HasPrefix(got.SSH.PublicKey, pub) || ssh.FingerprintSHA256(signer.PublicKey()) != got.SSH.Fingerprint {
		t.Errorf("SSH public key %q / %q, fingerprint %q / %q", got.SSH.PublicKey, pub, got.SSH.Fingerprint, ssh.FingerprintSHA256(signer.PublicKey()))
	}
	if len(got.Imports) > 0 {
		t.Errorf("import/export: %v", got.Imports)
	}
	if len(got.FuzzImports) > 0 {
		t.Errorf("importer fuzzing: %v", got.FuzzImports)
	}
	if len(got.Sites)+len(got.Matches) > 0 {
		t.Errorf("domain matching: %v %v", got.Sites, got.Matches)
	}
	for _, bad := range []string{"script", "onerror", "onclick", "javascript:", "iframe", "style", "svg", "src=", "class=", "99999999"} {
		if strings.Contains(got.DocClean, bad) {
			t.Errorf("documentation keeps %q: %s", bad, got.DocClean)
		}
	}
	for _, good := range []string{"<h2>T</h2>", "<b>there</b>", `<img data-att="11111111-2222-4333-8444-555555555555">`, `<a href="https://e.example/x">ok</a>`, "bad", `<td colspan="2">c</td>`} {
		if !strings.Contains(got.DocClean, good) {
			t.Errorf("documentation lacks %q: %s", good, got.DocClean)
		}
	}
	if got.QR != qrText {
		t.Errorf("QR code read as %q", got.QR)
	}
	if !got.Send1 || !got.Send2 {
		t.Errorf("secret links: %v %v", got.Send1, got.Send2)
	}
	if !got.AccountRoundTrip || !got.GenPassword || !got.GenPhrase || !got.Uniform || !got.UUID {
		t.Errorf("browser checks: %+v", got)
	}
	if !got.OwnPublicKey || got.OtherPublicKey != "refused" {
		t.Errorf("own public key from the private key: %v, another public key from the server: %s", got.OwnPublicKey, got.OtherPublicKey)
	}
	if !got.KDFOrder {
		t.Error("kdfBelow or kdfWeaker orders key derivation settings wrongly")
	}
	if got.ShortSalt != "the key derivation salt is too short" {
		t.Errorf("a 15-byte salt: %s", got.ShortSalt)
	}
	if !got.SafeTypes {
		t.Error("safeFileType lets a page type through")
	}
}
