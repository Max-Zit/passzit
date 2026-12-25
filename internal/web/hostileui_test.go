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
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestHostileContentInBrowser uses the real web vault against what another
// member of a vault wrote into items, and against a server (or its database,
// or a proxy) that answers something else than the truth: nothing is
// deleted that the user did not mean, and no vault key or item goes to a
// key the user did not agree to.
func TestHostileContentInBrowser(t *testing.T) {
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
	e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-1")
	e.srv.DevNo2FA = true
	pv := admin.personal()
	put := func(c *client, vault, id string, data map[string]any) {
		c.sync(0)
		var rev int64
		for _, it := range c.sync(0).Items {
			if it.ID == id {
				rev = it.Revision
			}
		}
		c.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Revision: rev, Data: c.sealItem(vault, id, data)}, nil)
	}
	login := func(name string) map[string]any {
		return map[string]any{"type": "login", "name": name, "login": map[string]any{"username": "u", "password": "secret-of-" + name, "urls": []string{}, "totp": ""}, "notes": "", "fields": []any{}}
	}
	mine := newUUID()
	put(admin, pv, mine, login("Mine"))
	team, tkey := admin.newShared("Team")
	victim, vkey := admin.newShared("Victim")
	bobID := admin.share(team, tkey, bob.email, "edit")
	admin.share(victim, vkey, bob.email, "view")
	carolID, carolPub := admin.directoryKey("carol@example.com")

	// what bob may write into Team
	bad := "../vaults/" + victim
	planted := login("Planted")
	planted["attachments"] = []map[string]any{{"id": bad, "name": "invoice.pdf", "size": 10, "type": "application/pdf", "key": b64(vaultcrypto.Random(32))},
		{"id": bad, "name": "picture", "size": 10, "type": "image/png", "key": b64(vaultcrypto.Random(32)), "doc": true}}
	put(bob, team, newUUID(), planted)
	put(bob, team, newUUID(), map[string]any{"type": "login", "name": 7, "login": map[string]any{"username": 1, "password": []int{1}, "urls": 1}, "fields": "x", "connect": map[string]any{"tool": "ssh", "host": 1, "port": "x"}, "history": 3, "attachments": 5, "doc": 1})
	put(bob, team, newUUID(), map[string]any{"type": "login", "name": "Second", "login": "text", "notes": 5})

	evilPub, evilPriv, _ := vaultcrypto.NewKeyPair()
	evilKey := vaultcrypto.Random(32)
	var mu sync.Mutex
	mode := ""
	is := func(m string) bool { mu.Lock(); defer mu.Unlock(); return mode == m }
	var writes []string // what the page sent while the server lied
	h := e.srv.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/") {
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			writes = append(writes, r.Method+" "+r.URL.Path+" "+string(b))
			mu.Unlock()
			r.Body = io.NopCloser(strings.NewReader(string(b)))
			r.ContentLength = int64(len(b))
		}
		rec := httptest.NewRecorder()
		change := func(f func(body []byte) any) {
			h.ServeHTTP(rec, r)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(f(rec.Body.Bytes()))
		}
		switch {
		case is("lost") && r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/items/") && !strings.Contains(r.URL.Path, "/files/"):
			// the save works, its answer does not arrive
			mu.Lock()
			mode = ""
			mu.Unlock()
			h.ServeHTTP(rec, r)
			w.WriteHeader(http.StatusBadGateway)
		case (is("personal") || is("swapped")) && r.URL.Path == "/api/revision":
			writeJSON(w, http.StatusOK, revResp{Revision: 1 << 40})
		case (is("personal") || is("swapped") || is("older")) && r.URL.Path == "/api/sync":
			mu.Lock()
			writes = append(writes, "SYNC "+r.URL.RawQuery)
			mu.Unlock()
			change(func(b []byte) any {
				var s store.Sync
				_ = json.Unmarshal(b, &s)
				for i := range s.Vaults {
					v := &s.Vaults[i]
					switch {
					case is("personal") && v.ID == pv:
						v.Kind = "shared"
						v.Rights = "manage"
						v.WrappedKey, _ = vaultcrypto.SealTo(admin.keys.public, evilKey, vaultcrypto.AADVaultKey(pv))
						v.Data, _ = vaultcrypto.Seal(evilKey, []byte("My vault"), vaultcrypto.AADVaultName(pv))
					case is("swapped") && v.ID == team:
						v.WrappedKey, _ = vaultcrypto.SealTo(admin.keys.public, evilKey, vaultcrypto.AADVaultKey(team))
						v.Data, _ = vaultcrypto.Seal(evilKey, []byte("Team"), vaultcrypto.AADVaultName(team))
					case is("older") && v.ID == victim:
						v.WrappedKey, _ = vaultcrypto.SealTo(admin.keys.public, evilKey, vaultcrypto.AADVaultKey(victim))
						v.Data, _ = vaultcrypto.Seal(evilKey, []byte("Victim"), vaultcrypto.AADVaultName(victim))
					}
				}
				return s
			})
		case is("twice") && r.URL.Path == "/api/vaults/pending":
			p := store.Pending{VaultID: team, UserID: carolID, Email: "carol@example.com", Rights: "view", GroupID: 1}
			a, b := p, p
			a.PublicKey, b.PublicKey = b64(evilPub), b64(carolPub)
			own := p
			own.UserID, own.VaultID, own.PublicKey, own.Email = bobID, pv, b64(bob.keys.public), bob.email
			writeJSON(w, http.StatusOK, []store.Pending{a, b, own})
		case is("still") && r.Method == http.MethodGet && r.URL.Path == "/api/vaults/"+team+"/members":
			change(func(b []byte) any {
				var m vaultMembersResp
				_ = json.Unmarshal(b, &m)
				for _, x := range m.Members {
					if x.UserID == bobID {
						return m
					}
				}
				m.Members = append(m.Members, store.Member{UserID: bobID, Email: bob.email, Rights: "edit", PublicKey: b64(bob.keys.public)})
				return m
			})
		default:
			h.ServeHTTP(w, r)
		}
	})
	result := make(chan []byte, 1)
	mux.HandleFunc("/drive", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		_, _ = io.WriteString(w, `<!doctype html><script type="module" src="/drive.js"></script>`)
	})
	mux.HandleFunc("/drive.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", "hostileui.js"))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"email": admin.email, "pw": admin.pw})
	})
	mux.HandleFunc("/drive/mode", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		mode = r.FormValue("m")
		writes = nil
	})
	mux.HandleFunc("/drive/step", func(_ http.ResponseWriter, r *http.Request) { t.Log(r.FormValue("s")) })
	mux.HandleFunc("/drive/writes", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(append([]string{}, writes...))
	})
	mux.HandleFunc("/drive/result", func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		result <- b
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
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

	// ---- the server's side
	vaults := map[string]bool{}
	s := admin.sync(0)
	for _, v := range s.Vaults {
		vaults[v.ID] = true
	}
	if !vaults[victim] || !vaults[team] || !vaults[pv] {
		t.Fatalf("a vault is gone: %v", vaults)
	}
	for _, it := range s.Items {
		if _, err := vaultcrypto.Open(evilKey, it.Data, vaultcrypto.AADItem(it.VaultID, it.ID)); err == nil {
			t.Errorf("item %s is sealed with the key the server made", it.ID)
		}
		p, err := vaultcrypto.Open(admin.vaults[it.VaultID], it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			t.Errorf("item %s does not open: %v", it.ID, err)
			continue
		}
		// the file whose save lost its answer is still there
		var d struct {
			Name        any
			Attachments json.RawMessage
		}
		if json.Unmarshal(p, &d) == nil && d.Name == "Mine" {
			var files []struct{ ID string }
			if json.Unmarshal(d.Attachments, &files) != nil || len(files) != 1 {
				t.Errorf("the attached file is not in the item: %s", d.Attachments)
			} else if code, _ := admin.do("GET", "/api/files/"+files[0].ID, nil, nil); code != http.StatusOK {
				t.Errorf("the item names a file that was removed: %d", code)
			}
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	for _, w := range writes {
		i := strings.Index(w, "{")
		if i < 0 {
			continue
		}
		var q map[string]any
		_ = json.Unmarshal([]byte(w[i:]), &q)
		if k, _ := q["wrapped_key"].(string); k != "" {
			if _, err := vaultcrypto.OpenSealed(evilPriv, k, vaultcrypto.AADVaultKey(team)); err == nil {
				t.Errorf("a vault key went to the server's key: %s", w[:i])
			}
		}
	}
}
