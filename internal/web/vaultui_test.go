package web

import (
	"context"
	"encoding/json"
	"fmt"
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
	// bob gave admin emergency access to a vault with one item of every kind
	bpv := bob.personal()
	bput := func(id string, data map[string]any) {
		var sealed string
		if data != nil {
			sealed = bob.sealItem(bpv, id, data)
		} else {
			// sealed with another key: damaged for everybody
			sealed, _ = vaultcrypto.Seal(vaultcrypto.Random(32), []byte("{}"), vaultcrypto.AADItem(bpv, id))
		}
		bob.must("PUT", "/api/items/"+id, putItemReq{VaultID: bpv, Data: sealed}, nil)
	}
	router, folder, file, page := newUUID(), newUUID(), newUUID(), newUUID()
	fkey := vaultcrypto.Random(32)
	bput(folder, map[string]any{"type": "folder", "name": "Lab"})
	bput(router, map[string]any{"type": "login", "name": "Router", "parent": folder, "login": map[string]any{"username": "admin@router", "password": "router-secret", "urls": []string{"https://router"}, "totp": "JBSWY3DPEHPK3PXP"},
		"fields": []any{map[string]any{"name": "Inventory", "value": "42"}}, "connect": map[string]any{"tool": "ssh", "host": "10.0.0.1", "port": 22, "user": "root"},
		"attachments": []any{map[string]any{"id": file, "name": "manual.txt", "size": 10, "type": "text/plain", "key": b64(fkey)}},
		"doc":         map[string]any{"preview": "Restart", "file": map[string]any{"id": page, "key": b64(fkey), "size": 10}}})
	for id, text := range map[string]string{file: "the manual", page: "<p>Restart it with the red button.</p>"} {
		s, _ := vaultcrypto.Seal(fkey, []byte(text), vaultcrypto.AADFile(id))
		sealed, err := b64Decode(s)
		if err != nil {
			t.Fatal(err)
		}
		if code, out := bob.raw("PUT", "/api/items/"+router+"/files/"+id, sealed); code != http.StatusOK {
			t.Fatalf("file: %d %s", code, out)
		}
	}
	bput(newUUID(), map[string]any{"type": "card", "name": "Bank card", "card": map[string]any{"holder": "Ana Holder", "number": "4111111111111111", "expMonth": "12", "expYear": "2030"}})
	bput(newUUID(), map[string]any{"type": "identity", "name": "Me", "identity": map[string]any{"title": "Dr", "first": "Bob", "last": "B"}})
	bput(newUUID(), map[string]any{"type": "sshkey", "name": "Key of the server", "ssh": map[string]any{"publicKey": "ssh-ed25519 AAAA", "privateKey": "PRIVATE KEY"}})
	bput(newUUID(), map[string]any{"type": "login", "name": "Linked device", "login": map[string]any{"username": "", "password": "", "urls": []string{}}, "connect": map[string]any{"tool": "rdp", "host": "10.0.0.2", "port": 0},
		"source": map[string]any{"kind": "item", "vault": bpv, "item": router, "sign": "", "name": "Router login"}})
	bput(newUUID(), nil)
	adminID, adminPub := bob.directoryKey(admin.email)
	var bl struct {
		Contacts []store.Emergency `json:"contacts"`
		Vault    struct {
			WrappedKey string `json:"wrapped_key"`
		} `json:"vault"`
	}
	bob.must("GET", "/api/emergency", nil, &bl)
	bvk, err := vaultcrypto.Open(bob.keys.account, bl.Vault.WrappedKey, vaultcrypto.AADVaultKey(bpv))
	if err != nil {
		t.Fatal(err)
	}
	sealedVK, _ := vaultcrypto.SealTo(adminPub, bvk, "passzit/emergency/v2|bob@example.com|"+admin.email+"|"+bpv)
	bob.must("POST", "/api/emergency", addEmergencyReq{factorReq: bob.proof(bob.code()), GranteeID: adminID, SealedKey: sealedVK, WaitDays: 2, KeyKind: store.EmergencyKeyVault}, nil)
	bob.must("GET", "/api/emergency", nil, &bl)
	admin.must("POST", fmt.Sprintf("/api/emergency/%d/request", bl.Contacts[0].ID), nil, nil)
	bob.must("POST", fmt.Sprintf("/api/emergency/%d/approve", bl.Contacts[0].ID), nil, nil)
	// a recovery key
	raw := vaultcrypto.Random(20)
	cur, _ := admin.authKey(admin.email, admin.pw)
	rw, _ := vaultcrypto.Seal(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryWrap), admin.keys.account, vaultcrypto.AADAccountKey())
	admin.must("POST", "/api/account/recovery", recoveryReq{factorReq: factorReq{CurrentAuth: cur}, RecoveryAuth: b64(vaultcrypto.Derive(raw, vaultcrypto.InfoRecoveryAuth)), RecoveryWrappedKey: rw}, nil)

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
