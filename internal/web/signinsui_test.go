package web

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestSignInsInBrowser works with items that hold several sign-ins in the
// web vault: tags, menus, details, the editor, "Merge into one item", links,
// export; at the end the server's side is read back.
func TestSignInsInBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := os.Stat(filepath.Join("static", "pz", "argon2.wasm")); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	e.srv.DevNo2FA = true
	pv := admin.personal()
	team, _ := admin.newShared("Team")
	admin.sync(0)
	put := func(vault string, data map[string]any) string {
		id := newUUID()
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: admin.sealItem(vault, id, data)}, nil)
		return id
	}
	login := func(name, user, pw, notes string, connect map[string]any, urls ...string) map[string]any {
		if urls == nil {
			urls = []string{}
		}
		d := map[string]any{"type": "login", "name": name, "notes": notes, "fields": []any{}, "login": map[string]any{"username": user, "password": pw, "urls": urls, "totp": ""}}
		if connect != nil {
			d["connect"] = connect
		}
		return d
	}
	ssh := func(host string) map[string]any { return map[string]any{"tool": "ssh", "host": host, "port": 0} }
	ids := map[string]string{}
	two := login("Two", "admin", "Web-1", "", nil, "https://10.0.0.1:8443")
	two["later"] = "kept"
	two["logins"] = []any{map[string]any{"id": "s1", "username": "bzadmin", "password": "Ssh-1", "urls": []string{}, "totp": "", "future": "kept", "connect": ssh("10.0.0.1")}}
	ids["Two"] = put(pv, two)
	ids["One"] = put(pv, login("One", "admin", "One-1", "", nil, "https://10.0.0.2"))
	ids["Plain"] = put(pv, map[string]any{"type": "note", "name": "Plain", "notes": "x"})
	ids["web"] = put(pv, login("Backup - 10.0.0.3 - Web", "admin", "Web-3", "web note", nil, "https://10.0.0.3"))
	withFile := login("Backup - 10.0.0.3 - SSH", "bzadmin", "Ssh-3", "ssh note", ssh("10.0.0.3"))
	ids["ssh"] = put(pv, withFile)
	key, file := vaultcrypto.Random(32), newUUID()
	sealed, _ := vaultcrypto.Seal(key, []byte("the manual"), vaultcrypto.AADFile(file))
	raw, err := b64Decode(sealed)
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := admin.raw("PUT", "/api/items/"+ids["ssh"]+"/files/"+file, raw); code != http.StatusOK {
		t.Fatalf("file: %d %s", code, msg)
	}
	withFile["attachments"] = []any{map[string]any{"id": file, "name": "manual.txt", "size": 10, "type": "text/plain", "key": b64(key)}}
	withFile["fields"] = []any{map[string]any{"name": "Rack", "value": "7", "hidden": false}}
	withFile["history"] = []any{map[string]any{"password": "Ssh-0", "changed": "2026-01-01T00:00:00Z", "by": "x"}}
	admin.must("PUT", "/api/items/"+ids["ssh"], putItemReq{VaultID: pv, Revision: admin.revisions()[ids["ssh"]], Data: admin.sealItem(pv, ids["ssh"], withFile)}, nil)
	// the same credentials: one sign-in with both, not two
	ids["same1"] = put(pv, login("Same A", "root", "Same-1", "", nil, "https://10.0.0.4"))
	ids["same2"] = put(pv, login("Same B", "root", "Same-1", "", ssh("10.0.0.4")))
	// a member may write anything into an item: it must not stop the page
	put(pv, login("Strange", "x", "Strange-1", "", map[string]any{"tool": "constructor", "host": "h"}))
	strange := login("Strange 2", "x", "Strange-2", "", nil)
	strange["logins"] = []any{map[string]any{"id": "__proto__", "connect": map[string]any{"tool": "x:toString", "host": "h", "port": "many"}}}
	put(pv, strange)
	put(team, login("Team device", "t", "Team-1", "", ssh("10.0.0.5")))
	driveBrowser(t, br, e.srv.Handler(), "signinsui.js", map[string]string{"email": admin.email, "pw": admin.pw})

	type signIn struct {
		ID, Username, Password, Future string
		URLs                           []string
		Connect                        *struct{ Tool, Host string }
		History                        []struct{ Password string }
	}
	type data struct {
		signIn
		Name, Notes, Later string
		Login              signIn
		Logins             []signIn
		Fields             []struct{ Name, Value string }
		Attachments        []struct{ ID, Name, Key string }
	}
	got, trashed := map[string]data{}, map[string]bool{}
	for _, it := range admin.sync(0).Items {
		p, err := vaultcrypto.Open(admin.vaults[it.VaultID], it.Data, vaultcrypto.AADItem(it.VaultID, it.ID))
		if err != nil {
			t.Fatal(err)
		}
		var d data
		if err := json.Unmarshal(p, &d); err != nil {
			t.Fatal(err)
		}
		got[it.ID], trashed[it.ID] = d, it.DeletedAt != nil
	}
	d := got[ids["Two"]]
	if d.Login.Password != "Web-1" || d.Later != "kept" || d.Connect != nil || len(d.History) != 0 || len(d.Logins) != 1 {
		t.Fatalf("Two: %+v", d)
	}
	if s := d.Logins[0]; s.ID != "s1" || s.Username != "bzadmin" || s.Password != "Ssh-1" || s.Future != "kept" || s.Connect == nil || s.Connect.Host != "10.0.0.1" || len(s.History) != 1 || s.History[0].Password != "Ssh-2" {
		t.Errorf("Two, SSH: %+v", s)
	}
	d = got[ids["One"]]
	if d.Connect != nil || d.Login.Password != "One-1" || len(d.Logins) != 1 || d.Logins[0].Username != "sshuser" || d.Logins[0].Password != "Added-1" || d.Logins[0].Connect == nil || d.Logins[0].Connect.Host != "10.0.0.2" || d.Logins[0].ID == "" || len(d.Logins[0].URLs) != 0 {
		t.Errorf("One: %+v", d)
	}
	d = got[ids["web"]]
	if d.Name != "Backup - 10.0.0.3" || d.Notes != "web note\n\nssh note" || d.Connect != nil || d.Login.Username != "admin" || d.Login.Password != "Web-3" || len(d.Logins) != 1 || len(d.Fields) != 1 || len(d.Attachments) != 1 {
		t.Fatalf("merged: %+v", d)
	}
	if s := d.Logins[0]; s.Username != "bzadmin" || s.Password != "Ssh-3" || s.Connect == nil || s.Connect.Host != "10.0.0.3" || len(s.History) != 1 || s.History[0].Password != "Ssh-0" {
		t.Errorf("merged, SSH: %+v", s)
	}
	// its file is a copy of its own, so the trash may be emptied
	a := d.Attachments[0]
	if a.ID == file || a.Name != "manual.txt" {
		t.Errorf("file: %+v", a)
	}
	admin.must("DELETE", "/api/items/"+ids["ssh"], nil, nil)
	code, body := admin.raw("GET", "/api/files/"+a.ID, nil)
	k, _ := b64Decode(a.Key)
	if plain, err := vaultcrypto.Open(k, b64([]byte(body)), vaultcrypto.AADFile(a.ID)); code != http.StatusOK || err != nil || string(plain) != "the manual" {
		t.Errorf("the file of the merged item: %d %v", code, err)
	}
	if !trashed[ids["ssh"]] || trashed[ids["web"]] || !trashed[ids["same2"]] || trashed[ids["same1"]] {
		t.Errorf("trash: %v", trashed)
	}
	d = got[ids["same1"]]
	if len(d.Logins) != 0 || d.Connect == nil || d.Connect.Host != "10.0.0.4" || d.Login.Password != "Same-1" || len(d.Login.URLs) != 1 {
		t.Errorf("same credentials: %+v", d)
	}
}
