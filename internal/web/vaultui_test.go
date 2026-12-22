package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestVaultInBrowser uses the real web vault like a person, in a headless
// browser: sign in, take somebody out of a shared vault and add somebody
// else in the same dialog, a change from another device between this page's
// own saves, an export, and a recovery whose last step fails once.
func TestVaultInBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := os.Stat(filepath.Join("static", "pz", "argon2.wasm")); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	carol := e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-1")
	e.srv.DevNo2FA = true
	pv := admin.personal()
	put := func(vault, id, name, pw string, rev int64) {
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Revision: rev, Data: admin.sealItem(vault, id, map[string]any{"type": "login", "name": name,
			"login": map[string]any{"username": "u", "password": pw, "urls": []string{}, "totp": ""}, "notes": "", "fields": []any{}})}, nil)
	}
	mine, other := newUUID(), newUUID()
	put(pv, mine, "Mine", "p", 0)
	put(pv, other, "Other", "p", 0)
	vid, key := admin.newShared("Team")
	shared := newUUID()
	put(vid, shared, "Shared login", "old-secret", 0)
	bobID := admin.share(vid, key, "bob@example.com", "view")
	// a recovery key
	raw := vaultcrypto.Random(20)
	cur, _ := admin.authKey(admin.email, admin.pw)
	rw, _ := vaultcrypto.Seal(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryWrap), admin.keys.account, vaultcrypto.AADAccountKey())
	admin.must("POST", "/api/account/recovery", recoveryReq{CurrentAuth: cur, RecoveryAuth: b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth)), RecoveryWrappedKey: rw}, nil)

	mux := http.NewServeMux()
	fail := 0
	h := e.srv.Handler()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/recover/finish" && fail == 0 {
			fail++
			http.Error(w, `{"error":"busy","message":"in trouble"}`, http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	})
	result := make(chan []byte, 1)
	mux.HandleFunc("/drive", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// like the vault, or the browser keeps the two windows apart
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		_, _ = io.WriteString(w, `<!doctype html><script type="module" src="/drive.js"></script>`)
	})
	mux.HandleFunc("/drive.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", "vaultui.js"))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"email": admin.email, "pw": admin.pw, "recovery": vaultcrypto.FormatRecoveryKey(raw)})
	})
	// another device changes an item
	mux.HandleFunc("/drive/edit", func(w http.ResponseWriter, r *http.Request) {
		revs := admin.revisions()
		if r.FormValue("what") == "shared" {
			put(vid, shared, "Shared login", "new-secret", revs[shared])
		} else {
			put(pv, other, "Other changed", "p", revs[other])
		}
	})
	mux.HandleFunc("/drive/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		result <- b
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-popup-blocking",
		"--window-size=1280,900", "--lang=en", "--user-data-dir="+browserProfile(t), ts.URL+"/drive") // #nosec G204 -- the test's own browser and server
	if err := cmd.Start(); err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	var got struct {
		Steps []struct {
			Name, Info string
			OK         bool
		}
	}
	select {
	case b := <-result:
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("the browser did not report in time")
	}
	for _, s := range got.Steps {
		if s.OK {
			t.Logf("ok: %s %s", s.Name, s.Info)
		} else {
			t.Errorf("%s: %s", s.Name, s.Info)
		}
	}
	// the server's side: carol reads the vault with the new key, the change
	// of the other device survived the new key, bob is out
	var ref store.VaultRef
	s := carol.sync(0)
	for _, v := range s.Vaults {
		if v.ID == vid {
			ref = v
		}
	}
	if ref.ID == "" || ref.KeyVersion != 2 {
		t.Fatalf("carol's vault: %+v", ref)
	}
	found := false
	for _, it := range s.Items {
		if it.ID == shared {
			p, err := vaultcrypto.Open(carol.vaults[vid], it.Data, vaultcrypto.AADItem(vid, shared))
			if err != nil || !strings.Contains(string(p), "new-secret") {
				t.Fatalf("carol opens the item: %v, newest content %v", err, strings.Contains(string(p), "new-secret"))
			}
			found = true
		}
	}
	if !found {
		t.Fatal("carol does not see the item")
	}
	for _, v := range bob.sync(0).Vaults {
		if v.ID == vid {
			t.Fatalf("bob (%d) is still in", bobID)
		}
	}
}
