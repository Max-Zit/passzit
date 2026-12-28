package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestFoldersInBrowser: folders are closed at first and the browser remembers
// for each account which ones were left open; a damaged item does not keep a
// vault from a new key; a sign-out reaches the other tabs.
func TestFoldersInBrowser(t *testing.T) {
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
	put := func(c *client, vault string, data map[string]any) string {
		id := newUUID()
		c.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: c.sealItem(vault, id, data)}, nil)
		return id
	}
	login := func(name, folder string) map[string]any {
		return map[string]any{"type": "login", "name": name, "folder": folder, "login": map[string]any{"username": "u", "password": "pw", "urls": []string{}}}
	}
	folder := func(name, parent string) map[string]any {
		return map[string]any{"type": "folder", "name": name, "parent": parent}
	}
	team, teamKey := admin.newShared("Team")
	bobID := admin.share(team, teamKey, "bob@example.com", "edit")
	bob.sync(0)
	pv := admin.personal()
	office := put(admin, pv, folder("Office", ""))
	rack := put(admin, pv, folder("Rack", office))
	put(admin, pv, folder("Empty", ""))
	put(admin, pv, login("Router", rack))
	put(admin, pv, login("Shop", ""))
	put(admin, pv, map[string]any{"type": "constructor", "name": "Odd type", "folder": ""})
	put(bob, bob.personal(), folder("Bobs", ""))
	srvs := put(admin, team, folder("Servers", ""))
	put(admin, team, login("Web 1", srvs))
	// sealed with a key nobody has
	bad := newUUID()
	junk, _ := vaultcrypto.Seal(vaultcrypto.Random(32), []byte(`{}`), vaultcrypto.AADItem(team, bad))
	admin.must("PUT", "/api/items/"+bad, putItemReq{VaultID: team, Data: junk}, nil)
	admin.must("DELETE", "/api/vaults/"+team+"/members/"+itoa(bobID), nil, nil)
	driveBrowser(t, br, e.srv.Handler(), "foldersui.js", map[string]string{"email": admin.email, "pw": admin.pw, "email2": bob.email, "pw2": bob.pw})
	for _, it := range admin.sync(0).Items {
		if it.ID == bad {
			t.Error("the damaged item is still there")
		}
	}
}

func TestClock(t *testing.T) {
	z, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip(err)
	}
	c := clockAt(time.Date(2026, 12, 28, 0, 16, 28, 0, z))
	if c.Text != "2026-12-28 00:16:28" || c.Off != 3600 || c.Off2 != 7200 || c.Turn != time.Date(2027, 3, 28, 1, 0, 0, 0, time.UTC).UnixMilli() {
		t.Fatalf("%+v", c)
	}
	if c = clockAt(time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)); c.Turn != 0 || c.Off != 0 || c.Off2 != 0 {
		t.Fatalf("a zone without changes: %+v", c)
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	if _, page := admin.get("/account"); !strings.Contains(page, `id="clock"`) || !strings.Contains(page, `data-off2="`) {
		t.Fatal("no clock in the side menu")
	}
}
