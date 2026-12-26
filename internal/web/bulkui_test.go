package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// browserVault is a signed-in administrator with a vault for a browser test.
func browserVault(t *testing.T) (br string, e *env, admin *client, put func(vault string, data map[string]any) string) {
	t.Helper()
	if br = browserPath(); br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := os.Stat(filepath.Join("static", "pz", "argon2.wasm")); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	e = newEnv(t)
	admin = e.setupAdmin()
	e.srv.DevNo2FA = true
	return br, e, admin, func(vault string, data map[string]any) string {
		id := newUUID()
		if data["notes"] == nil {
			data["notes"] = ""
		}
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: admin.sealItem(vault, id, data)}, nil)
		return id
	}
}

func newLogin(name, user, pw string, connect map[string]any, urls ...string) map[string]any {
	if urls == nil {
		urls = []string{}
	}
	d := map[string]any{"type": "login", "name": name, "fields": []any{}, "login": map[string]any{"username": user, "password": pw, "urls": urls, "totp": ""}}
	if connect != nil {
		d["connect"] = connect
	}
	return d
}

func connectTo(tool, host string) map[string]any {
	return map[string]any{"tool": tool, "host": host, "port": 0}
}

// opened reads every item of the account as it is on the server.
func (c *client) opened(t *testing.T) (data map[string]map[string]any, trashed map[string]bool) {
	t.Helper()
	data, trashed = map[string]map[string]any{}, map[string]bool{}
	for _, it := range c.sync(0).Items {
		p, err := vaultcrypto.Open(c.vaults[it.VaultID], it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			t.Fatal(err)
		}
		var d map[string]any
		if err := json.Unmarshal(p, &d); err != nil {
			t.Fatal(err)
		}
		data[it.ID], trashed[it.ID] = d, it.DeletedAt != nil
	}
	return data, trashed
}

func named(all map[string]map[string]any, name string) map[string]any {
	for _, d := range all {
		if d["name"] == name {
			return d
		}
	}
	return nil
}

// TestBulkInBrowser selects several items in the web vault, deletes,
// restores and changes them, duplicates an item and cleans up after an
// import; at the end the server's side is read back.
func TestBulkInBrowser(t *testing.T) {
	br, e, admin, put := browserVault(t)
	pv := admin.personal()
	admin.newShared("Team")
	admin.sync(0)
	folder := put(pv, map[string]any{"type": "folder", "name": "Old stuff", "parent": ""})
	for _, n := range []string{"In folder A", "In folder B"} {
		d := newLogin(n, "x", "Folder-"+n, nil)
		d["folder"] = folder
		put(pv, d)
	}
	forum := put(pv, newLogin("Forum 1", "f1", "Forum-1", nil))
	put(pv, newLogin("Forum 2", "f2", "Forum-2", nil))
	put(pv, newLogin("Forum 3", "f3", "Forum-3", nil))
	uses := newLogin("Linked device", "", "", connectTo("rdp", "10.0.0.8"))
	uses["source"] = map[string]any{"kind": "item", "vault": pv, "item": forum, "sign": "", "name": "the first"}
	put(pv, uses)
	put(pv, map[string]any{"type": "note", "name": "Note", "notes": "x"})
	gone := put(pv, newLogin("Gone before", "g", "Gone-1", nil))
	admin.must("POST", "/api/items/"+gone+"/trash", nil, nil)
	put(pv, newLogin("www.a.example", "a", "A-1", nil))
	put(pv, newLogin("www.b.example", "b", "B-1", nil))
	two := newLogin("Two users", "one", "One-1", nil)
	two["logins"] = []any{map[string]any{"id": "s1", "username": "two", "password": "Two-1", "urls": []string{}, "totp": "", "connect": connectTo("ssh", "10.0.0.7")}}
	put(pv, two)
	// found by the clean-up: two extra ones, one with a note that is kept
	kept := newLogin("Shop kept", "s", "Shop-1", nil, "https://shop.example/login/")
	kept["fields"] = []any{map[string]any{"name": "Customer", "value": "7", "hidden": false}}
	kept["notes"] = "the fullest"
	put(pv, kept)
	put(pv, newLogin("Shop", "s", "Shop-1", nil, "https://SHOP.example/login"))
	put(pv, newLogin("Shop other page", "s", "Shop-1", nil, "https://shop.example/payroll"))
	put(pv, newLogin("Shop old", "s", "Shop-1", nil, "http://shop.example/login"))
	noted := newLogin("Shop with note", "s", "Shop-1", nil, "https://shop.example/login?x=1")
	noted["notes"] = "do not lose me"
	put(pv, noted)
	put(pv, newLogin("Site one", "first", "Site-1", nil, "https://site.example"))
	put(pv, newLogin("Site two", "second", "Site-2", nil, "https://site.example"))
	put(pv, newLogin("Empty", "nobody", "", nil, "https://empty.example"))
	dev := newLogin("Dev", "root", "Dev-1", connectTo("ssh", "10.0.0.9"))
	dev["rotation"] = map[string]any{"method": "linux", "days": 30}
	dev["history"] = []any{map[string]any{"password": "Dev-0", "changed": "2026-01-01T00:00:00Z", "by": "x"}}
	dev["passkey"] = map[string]any{"rpId": "dev.example", "credentialId": "x", "userName": "root"}
	id := put(pv, dev)
	key, file := vaultcrypto.Random(32), newUUID()
	sealed, _ := vaultcrypto.Seal(key, []byte("the manual"), vaultcrypto.AADFile(file))
	raw, _ := b64Decode(sealed)
	if code, msg := admin.raw("PUT", "/api/items/"+id+"/files/"+file, raw); code != http.StatusOK {
		t.Fatalf("file: %d %s", code, msg)
	}
	dev["attachments"] = []any{map[string]any{"id": file, "name": "manual.txt", "size": 10, "type": "text/plain", "key": b64(key)}}
	admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: pv, Revision: admin.revisions()[id], Data: admin.sealItem(pv, id, dev)}, nil)

	driveBrowser(t, br, e.srv.Handler(), "bulkui.js", map[string]string{"email": admin.email, "pw": admin.pw})

	all, trashed := admin.opened(t)
	if all[forum] != nil {
		t.Error("deleted for good, but still there")
	}
	d := named(all, "a.example")
	if d == nil || d["folder"] != folder || d["login"].(map[string]any)["password"] != "A-1" || d["login"].(map[string]any)["username"] != "same" {
		t.Errorf("changed together: %v", d)
	}
	if d := named(all, "Two users"); d["login"].(map[string]any)["username"] != "one" || d["folder"] != folder {
		t.Errorf("several sign-ins: %v", d)
	}
	c := named(all, "Dev (copy)")
	if c == nil || c["passkey"] != nil || c["rotation"] != nil || len(c["history"].([]any)) != 0 || c["login"].(map[string]any)["password"] != "Dev-2" {
		t.Fatalf("the copy: %v", c)
	}
	a := c["attachments"].([]any)[0].(map[string]any)
	if a["id"] == file || a["key"] == b64(key) || a["name"] != "manual.txt" {
		t.Errorf("the file of the copy: %v", a)
	}
	if o := all[id]; o["passkey"] == nil || o["rotation"] == nil || o["login"].(map[string]any)["password"] != "Dev-1" || o["attachments"].([]any)[0].(map[string]any)["id"] != file {
		t.Errorf("the original changed: %v", o)
	}
	for id, d := range all {
		if n := d["name"]; trashed[id] != (n == "Shop" || n == "Shop old" || n == "Gone before") {
			t.Errorf("%v in the trash: %v", n, trashed[id])
		}
	}
}
