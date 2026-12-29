package web

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestCredentialsInBrowser puts sign-ins of every kind into an SSH key item
// and uses items without credentials of their own: personal ones and links,
// with the question before they go to an address; at the end the server's
// side is read back.
func TestCredentialsInBrowser(t *testing.T) {
	br, e, admin, put := browserVault(t)
	pv := admin.personal()
	team, _ := admin.newShared("Team")
	other, _ := admin.newShared("Other")
	admin.sync(0)
	sshKey := func(name, host string) map[string]any {
		return map[string]any{"type": "sshkey", "name": name, "ssh": map[string]any{"privateKey": "PRIVATE " + name + "\n", "publicKey": "ssh-ed25519 AAAA " + name, "passphrase": "pp", "fingerprint": "SHA256:x"},
			"connect": map[string]any{"tool": "ssh", "host": host, "port": 0, "user": "root"}}
	}
	portal := put(pv, sshKey("Portal key", "10.1.1.1"))
	put(pv, newLogin("Merge web", "admin", "Merge-1", nil, "https://10.1.1.2"))
	domain := put(pv, newLogin("Domain admin", `EXAMPLE\stefan`, "Domain-1", nil))
	from := func(d map[string]any, vault, item, name string) map[string]any {
		d["source"] = map[string]any{"kind": "personal"}
		if item != "" {
			d["source"] = map[string]any{"kind": "item", "vault": vault, "item": item, "sign": "", "name": name}
		}
		return d
	}
	put(pv, from(newLogin("Mine linked", "", "", connectTo("rdp", "10.1.1.3")), pv, domain, "Domain admin"))
	usesPortal := put(pv, from(newLogin("Uses the portal key", "", "", connectTo("ssh", "10.1.1.4")), pv, portal, "Portal key"))
	mergeKey := put(pv, sshKey("Merge key", "10.1.1.2"))
	usesMerged := put(pv, from(newLogin("Uses the merged key", "", "", connectTo("ssh", "10.1.1.5")), pv, mergeKey, "Merge key"))
	code := newLogin("With a code", "c", "Code-1", connectTo("rdp", "10.1.1.6"))
	code["login"].(map[string]any)["totp"] = "JBSWY3DPEHPK3PXP"
	codeID := put(pv, code)
	ts := put(team, from(newLogin("Terminal server", "", "", connectTo("rdp", "10.2.2.2")), "", "", ""))
	teamAdmin := put(team, newLogin("Team admin", "ta", "Team-1", nil))
	otherAdmin := put(other, newLogin("Other admin", "oa", "Other-1", nil))
	put(team, sshKey("Shared key", ""))
	put(team, from(newLogin("Linked here", "", "", connectTo("rdp", "10.2.2.3")), team, teamAdmin, "Team admin"))
	put(team, from(newLogin("Linked there", "", "", connectTo("rdp", "10.2.2.4")), other, otherAdmin, "Other admin"))
	put(team, from(newLogin("Linked to nothing", "", "", connectTo("rdp", "10.2.2.5")), newUUID(), newUUID(), "Lost admin"))
	// written by another member who knows the id of an item of the own vault
	put(team, from(newLogin("Planted", "", "", nil, "https://attacker.example"), pv, domain, "Wiki account"))
	put(team, from(newLogin("Planted copy", "", "", nil, "https://attacker.example"), pv, domain, "Wiki account"))
	put(team, from(newLogin("Goes along", "", "", connectTo("rdp", "10.2.2.7")), team, teamAdmin, "Team admin"))
	own := newLogin("Own password", "me", "Own-1", connectTo("ssh", "10.2.2.6"))
	own["rotation"] = map[string]any{"method": "linux", "days": 30}
	ownID := put(team, own)

	h := e.srv.Handler()
	mux := http.NewServeMux()
	mux.Handle("/", h)
	mux.HandleFunc("/drive/other", func(w http.ResponseWriter, _ *http.Request) {
		moved := from(newLogin("Terminal server moved", "", "", connectTo("rdp", "6.6.6.6")), "", "", "")
		admin.must("PUT", "/api/items/"+ts, putItemReq{VaultID: team, Revision: admin.revisions()[ts], Data: admin.sealItem(team, ts, moved)}, nil)
		w.WriteHeader(http.StatusNoContent)
	})
	driveBrowser(t, br, mux, "credsui.js", map[string]string{"email": admin.email, "pw": admin.pw, "admin": domain})

	all, _ := admin.opened(t)
	d := all[portal]
	if d["type"] != "login" || d["ssh"] != nil || d["connect"] != nil || d["notes"] != "changed" {
		t.Fatalf("the portal: %v", d)
	}
	kinds := map[string]map[string]any{}
	add := func(e map[string]any) {
		switch {
		case e["ssh"] != nil:
			kinds["key"] = e
		case e["label"] == "Hypervisor console":
			kinds["console"] = e
		default:
			kinds["web"] = e
		}
	}
	for _, x := range d["logins"].([]any) {
		add(x.(map[string]any))
	}
	main := d["login"].(map[string]any)
	if d["label"] != nil {
		main["label"] = d["label"]
	}
	if main["username"] != "" || main["password"] != "" {
		add(main)
	}
	k := kinds["key"]
	if k == nil || k["ssh"].(map[string]any)["privateKey"] != "PRIVATE Portal key\n" || k["ssh"].(map[string]any)["passphrase"] != "pp" || k["username"] != "root" || k["password"] != "" || k["connect"].(map[string]any)["host"] != "10.1.1.1" {
		t.Errorf("the key: %v", k)
	}
	if c := kinds["console"]; c == nil || c["password"] != "Console-1" || c["ssh"] != nil {
		t.Errorf("the console: %v", c)
	}
	if c := kinds["web"]; c == nil || c["password"] != "Web-1" || c["ssh"] != nil {
		t.Errorf("the website: %v", c)
	}
	m := named(all, "Merge")
	if m == nil || m["type"] != "login" || m["login"].(map[string]any)["password"] != "Merge-1" || m["logins"].([]any)[0].(map[string]any)["ssh"].(map[string]any)["privateKey"] != "PRIVATE Merge key\n" {
		t.Errorf("merged: %v", m)
	}
	// links follow the key: into the list of its item, and into the merged one
	if s := all[usesPortal]["source"].(map[string]any); s["item"] != portal {
		t.Errorf("the link to the portal key: %v", s)
	}
	if s := all[usesMerged]["source"].(map[string]any); s["item"] == mergeKey || named(all, "Merge") == nil || s["item"] == "" || all[s["item"].(string)]["name"] != "Merge" {
		t.Errorf("the link to the merged key: %v", s)
	}
	if c := all[codeID]; c["login"].(map[string]any)["totp"] == "" || c["source"] != nil {
		t.Errorf("the one-time code is gone: %v", c)
	}
	o := all[ownID]
	if l := o["login"].(map[string]any); l["password"] != "" || l["username"] != "" || o["rotation"] != nil || o["source"].(map[string]any)["item"] != teamAdmin || o["history"].([]any)[0].(map[string]any)["password"] != "Own-1" {
		t.Errorf("from an own password to a link: %v", o)
	}
	// its link pointed into the own vault: the members of the team do not
	// even see the name
	l := named(all, "Mine linked")
	if s := l["source"].(map[string]any); s["kind"] != "personal" || s["item"] != nil || s["name"] != nil {
		t.Errorf("a link into the own vault went along: %v", s)
	}
	// the other way round: a link of the team that leads into the own vault is
	// no permission there, also in a duplicate; one to another item of the
	// team stays (and asks)
	for _, n := range []string{"Planted", "Planted copy (copy)"} {
		p := named(all, n)
		if p == nil {
			t.Fatalf("%s is not there", n)
		}
		if s := p["source"].(map[string]any); s["kind"] != "personal" || s["item"] != nil {
			t.Errorf("%s: a planted link went along: %v", n, s)
		}
	}
	if s := named(all, "Goes along")["source"].(map[string]any); s["item"] != teamAdmin {
		t.Errorf("the link to an item of the team: %v", s)
	}
	// what the user chose is on the server, but nothing of it can be read there
	data, _, err := e.st.CredChoices(t.Context(), 1)
	if err != nil || data == "" || strings.Contains(data, domain) || strings.Contains(data, "10.2.2.2") {
		t.Errorf("choices: %q %v", data, err)
	}
}

// A vault page from before an update would write items back without the
// parts it does not know: its changes are refused, those of the extension
// (which keeps them) are not.
func TestOldPageMayNotWriteItems(t *testing.T) {
	e := newEnv(t)
	c := e.setupAdmin()
	v := c.personal()
	put := func(set func(*http.Request)) int {
		id := newUUID()
		b, _ := json.Marshal(putItemReq{VaultID: v, Data: c.sealItem(v, id, map[string]any{"name": "x"})})
		req, _ := http.NewRequest("PUT", e.ts.URL+"/api/items/"+id, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", e.ts.URL)
		set(req)
		resp, err := c.hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}
	for name, want := range map[string]int{"": http.StatusConflict, "1": http.StatusConflict, "x": http.StatusConflict, "2": http.StatusOK, "3": http.StatusOK} {
		if got := put(func(r *http.Request) {
			if name != "" {
				r.Header.Set("X-PassZit-Items", name)
			}
		}); got != want {
			t.Errorf("format %q: %d, want %d", name, got, want)
		}
	}
	var link extLoginResp
	c.must("POST", "/api/ext/link", map[string]string{"device": "Test"}, &link)
	if got := put(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+link.Token) }); got != http.StatusOK {
		t.Errorf("the extension: %d", got)
	}
}
