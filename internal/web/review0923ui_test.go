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
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestReview0923InBrowser uses the web vault like a person for the findings
// of 0.9.23 (testdata/review0923ui.js).
func TestReview0923InBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := os.Stat(filepath.Join("static", "pz", "argon2.wasm")); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	e.srv.DevNo2FA = true
	ctx := t.Context()
	pv := admin.personal()
	put := func(vault, id, name, pw string) {
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: admin.sealItem(vault, id, map[string]any{"type": "login", "name": name,
			"login": map[string]any{"username": "u", "password": pw, "urls": []string{"https://x.example"}, "totp": ""}, "notes": "", "fields": []any{}})}, nil)
	}
	mine, shared := newUUID(), newUUID()
	put(pv, mine, "Mine", "p")
	for name, d := range map[string]map[string]any{
		"Two ways": {"type": "login", "login": map[string]any{"username": "u", "password": "p", "urls": []string{"https://x.example"}},
			"logins": []any{map[string]any{"id": "s1", "username": "root", "password": "q", "connect": map[string]any{"tool": "ssh", "host": "10.0.0.1"}}}},
		"A key": {"type": "sshkey", "ssh": map[string]any{"privateKey": "KEY", "publicKey": "ssh-ed25519 AAAA"}, "connect": map[string]any{"tool": "ssh", "host": "10.0.0.2", "user": "root"}},
	} {
		d["name"] = name
		id := newUUID()
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: pv, Data: admin.sealItem(pv, id, d)}, nil)
	}
	vid, key := admin.newShared("Team")
	put(vid, shared, "Shared login", "old-secret")
	bobID := admin.share(vid, key, "bob@example.com", "view")
	end := time.Now().Add(72 * time.Hour).Truncate(time.Second)
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, Rights: "view", ExpiresAt: &end}, nil)
	code := admin.code()

	var lose atomic.Bool
	h := e.srv.Handler()
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/items/") && lose.CompareAndSwap(true, false) {
			h.ServeHTTP(httptest.NewRecorder(), r) // saved, but the answer is lost
			panic(http.ErrAbortHandler)
		}
		h.ServeHTTP(w, r)
	})
	data := func(it store.Item) (d struct{ Type, Name string }) {
		p, err := vaultcrypto.Open(admin.vaults[it.VaultID], it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err == nil {
			_ = json.Unmarshal(p, &d)
		}
		return d
	}
	mux.HandleFunc("/drive/ask", func(w http.ResponseWriter, r *http.Request) {
		var out any = map[string]bool{"ok": true}
		member := func() (m store.Member) {
			var v struct{ Members []store.Member }
			admin.must("GET", "/api/vaults/"+vid+"/members", nil, &v)
			for _, x := range v.Members {
				if x.UserID == bobID {
					m = x
				}
			}
			return m
		}
		switch r.FormValue("what") {
		case "lose":
			lose.Store(true)
		case "mine", "count":
			n, name := 0, ""
			for _, it := range admin.sync(0).Items {
				d := data(it)
				if it.ID == mine && r.FormValue("what") == "mine" {
					out = map[string]string{"type": d.Type}
				}
				if strings.HasPrefix(d.Name, "Once only") {
					n, name = n+1, d.Name
				}
			}
			if r.FormValue("what") == "count" {
				out = map[string]any{"count": n, "name": name}
			}
		case "bob":
			out = member()
		case "otherend":
			later := end.Add(24 * time.Hour)
			admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, Rights: "view", ExpiresAt: &later}, nil)
		case "uses":
			var n int
			_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM item_access WHERE item_id=$1 AND action='copy'`, shared).Scan(&n)
			out = map[string]int{"copy": n}
		case "contacts":
			var l struct{ Contacts []store.Emergency }
			admin.must("GET", "/api/emergency", nil, &l)
			out = map[string]int{"count": len(l.Contacts)}
		}
		_ = json.NewEncoder(w).Encode(out)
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
		http.ServeFile(w, r, filepath.Join("testdata", "review0923ui.js"))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"email": admin.email, "pw": admin.pw, "code": code})
	})
	mux.HandleFunc("/drive/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		result <- b
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	bctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(bctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-popup-blocking",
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
	case <-bctx.Done():
		t.Fatal("the browser did not report in time")
	}
	for _, s := range got.Steps {
		if s.OK {
			t.Logf("ok: %s %s", s.Name, s.Info)
		} else {
			t.Errorf("%s: %s", s.Name, s.Info)
		}
	}
}
