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

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// driveBrowser runs testdata/<script> in a headless browser beside the
// server h; the script reports steps to /drive/result.
func driveBrowser(t *testing.T, br string, h http.Handler, script string, cfg map[string]string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/", h)
	result := make(chan []byte, 1)
	mux.HandleFunc("/drive", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		// like the vault, or the browser keeps the two windows apart
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		_, _ = io.WriteString(w, `<!doctype html><script>addEventListener("error", (e) => fetch("/drive/result", { method: "POST", body: JSON.stringify({ steps: [{ name: "driver", info: e.message }] }) }))</script><script type="module" src="/drive.js"></script>`)
	})
	mux.HandleFunc("/drive.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", script))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(cfg) })
	mux.HandleFunc("/drive/result", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		result <- b
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()
	drive := ts.URL + "/drive"
	if cfg["host"] != "" { // security keys need a name
		drive = strings.Replace(drive, "127.0.0.1", cfg["host"], 1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-popup-blocking",
		"--window-size=1500,950", "--screen-info={1600x1000}", "--lang=en", "--user-data-dir="+browserProfile(t), drive) // #nosec G204 -- the test's own browser and server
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
}

// TestArrangeInBrowser moves items and folders by dragging and with "Move
// to…", opens the websites of a device, and changes the widths; at the end
// the server's side is read back.
func TestArrangeInBrowser(t *testing.T) {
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
	e.srv.DevNo2FA = true
	pv := admin.personal()
	team, teamKey := admin.newShared("Team")
	admin.share(team, teamKey, "bob@example.com", "view")
	// a vault of bob's that admin may only read: nothing goes in or out
	ro, roKey := bob.newShared("Read only")
	bob.share(ro, roKey, admin.email, "view")
	admin.sync(0)
	put := func(c *client, vault string, data map[string]any) string {
		id := newUUID()
		c.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: c.sealItem(vault, id, data)}, nil)
		return id
	}
	login := func(name, folder, tool string, urls ...string) map[string]any {
		d := map[string]any{"type": "login", "name": name, "folder": folder, "notes": "", "fields": []any{},
			"login": map[string]any{"username": "u", "password": "pw of " + name, "urls": urls, "totp": ""}}
		if tool != "" {
			d["connect"] = map[string]any{"tool": tool, "host": "10.0.0.1", "port": 0}
		}
		return d
	}
	ids := map[string]string{}
	ids["Office"] = put(admin, pv, map[string]any{"type": "folder", "name": "Office", "kind": "site", "parent": ""})
	ids["Rack"] = put(admin, pv, map[string]any{"type": "folder", "name": "Rack", "parent": ids["Office"]})
	ids["Servers"] = put(admin, team, map[string]any{"type": "folder", "name": "Servers", "parent": ""})
	// two members moved these into each other at the same time
	ring1, ring2 := newUUID(), newUUID()
	for id, d := range map[string]map[string]any{ring1: {"type": "folder", "name": "Ring 1", "parent": ring2}, ring2: {"type": "folder", "name": "Ring 2", "parent": ring1}} {
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: team, Data: admin.sealItem(team, id, d)}, nil)
	}
	put(admin, team, login("In the ring", ring1, ""))
	ids["Proxmox"] = put(admin, pv, login("Proxmox", "", "ssh", "https://10.0.0.1:8006"))
	ids["Router"] = put(admin, pv, login("Router", ids["Rack"], "ssh", "https://10.0.0.2", "javascript:alert(1)", "http://10.0.0.2:81"))
	ids["Shop"] = put(admin, pv, login("Shop", "", "", "https://shop.example"))
	ids["Plain SSH"] = put(admin, pv, login("Plain SSH", "", "ssh"))
	field := login("Multi", "", "")
	field["fields"] = []any{map[string]any{"name": "Key", "value": "line1\nline2\nline3", "hidden": true}}
	ids["Multi"] = put(admin, pv, field)
	put(bob, ro, login("Locked", "", ""))
	driveBrowser(t, br, e.srv.Handler(), "arrangeui.js", map[string]string{"email": admin.email, "pw": admin.pw})

	admin.sync(0)
	at := map[string]string{}
	for _, it := range admin.sync(0).Items {
		p, err := vaultcrypto.Open(admin.vaults[it.VaultID], it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			t.Fatalf("item %s: %v", it.ID, err)
		}
		var d struct {
			Name, Folder, Parent string
			Fields               []struct{ Value string }
			Login                struct{ Password string }
		}
		if err := json.Unmarshal(p, &d); err != nil {
			t.Fatal(err)
		}
		at[d.Name] = map[string]string{pv: "own", team: "team", ro: "ro"}[it.VaultID] + "/" + d.Folder + d.Parent
		if id := ids[d.Name]; id != "" && id != it.ID {
			t.Errorf("%s has another id", d.Name)
		}
		if strings.HasPrefix(d.Name, "Multi") && (len(d.Fields) != 1 || d.Fields[0].Value != "line1\nline2\nline3") {
			t.Errorf("the lines of a field: %+v", d.Fields)
		}
		if d.Name == "Router" && d.Login.Password != "pw of Router" {
			t.Errorf("content of a moved item: %+v", d)
		}
	}
	for name, want := range map[string]string{
		"Office": "team/" + ids["Servers"], "Rack": "team/" + ids["Office"], "Router": "team/" + ids["Rack"],
		"Proxmox": "team/" + ids["Servers"], "Shop": "team/" + ids["Servers"], "Plain SSH": "own/", "Multi 2": "own/", "Locked": "ro/",
	} {
		if at[name] != want {
			t.Errorf("%s is at %q, want %q", name, at[name], want)
		}
	}
	// bob, a member of Team, reads what came in
	n := 0
	for _, it := range bob.sync(0).Items {
		if it.VaultID == team {
			if _, err := vaultcrypto.Open(bob.vaults[team], it.Data, vaultcrypto.AADItem(team, it.ID)); err != nil {
				t.Errorf("bob: %v", err)
			}
			n++
		}
	}
	if n != 9 {
		t.Errorf("bob sees %d things in Team, want 9", n)
	}
}
