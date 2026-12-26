package web

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestOwnership calls every route that names an object (an id in the path or
// the form) as somebody it does not belong to: a user with no part in it,
// a member who may only read, a former member, and an administrator who is
// not in the vault. Each request is right in everything but the person: the
// owner sends the same one at the end and it works. Nothing may change for
// the others, and no answer may be a success.
//
// A route added to server.go without a row here fails the test.
func TestOwnership(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	owner := e.inviteUser(admin, "owner@example.com", "Owner-Master-Password-1")
	reader := e.inviteUser(admin, "reader@example.com", "Reader-Master-Password-1")
	former := e.inviteUser(admin, "former@example.com", "Former-Master-Password-1")
	stranger := e.inviteUser(admin, "stranger@example.com", "Stranger-Master-Password-1")
	contact := e.inviteUser(admin, "contact@example.com", "Contact-Master-Password-1")

	// ---- what belongs to the owner
	owner.addApp("Second")
	app := owner.apps()[1].ID
	vid, vkey := sharedVault(t, owner, "Team")
	other, _ := sharedVault(t, owner, "Other")
	readerID := addMember(t, owner, vid, vkey, reader.email, "view", nil)
	formerID := addMember(t, owner, vid, vkey, former.email, "manage", nil)
	owner.must("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, formerID), nil, nil)
	strangerID, strangerPub := admin.directoryKey(stranger.email)
	owner.sync(0)
	revs := map[string]int64{}
	item := func(vault string) string {
		id := newUUID()
		var rr revResp
		owner.must("PUT", "/api/items/"+id, putItemReq{VaultID: vault, Data: owner.sealItem(vault, id, map[string]any{"name": "x"})}, &rr)
		revs[id] = rr.Revision
		return id
	}
	it, trashed, purged, moved := item(vid), item(vid), item(vid), item(vid)
	for _, id := range []string{trashed, purged} {
		owner.must("POST", "/api/items/"+id+"/trash", nil, nil)
	}
	blob := vaultcrypto.Random(100)
	blob[0] = 1
	file, file2 := newUUID(), newUUID()
	if code, out := owner.raw("PUT", "/api/items/"+it+"/files/"+file, blob); code != http.StatusOK {
		t.Fatalf("file: %d %s", code, out)
	}
	pfile, pitem := newUUID(), item(owner.personal())
	if code, out := owner.raw("PUT", "/api/items/"+pitem+"/files/"+pfile, blob); code != http.StatusOK {
		t.Fatalf("personal file: %d %s", code, out)
	}
	folder := newUUID()
	fdata, _ := vaultcrypto.Seal(owner.keys.account, []byte("f"), vaultcrypto.AADFolder(folder))
	var fr revResp
	owner.must("PUT", "/api/folders/"+folder, putFolderReq{Data: fdata}, &fr)
	send := b64(vaultcrypto.Random(16))
	owner.must("POST", "/api/sends", createSendReq{ID: send, Data: b64(blob), MaxViews: 3, Hours: 5}, nil)
	exec := func(q string, args ...any) (id int64) {
		t.Helper()
		if err := e.st.Pool().QueryRow(ctx, q, args...).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	ownerID, ownerPub := admin.directoryKey(owner.email)
	contactID, _ := admin.directoryKey(contact.email)
	seal, _ := vaultcrypto.SealTo(ownerPub, vkey, "x")
	grant := func(grantee int64, asked bool, kind string) int64 {
		var at *time.Time
		if asked {
			at = &e.clock
		}
		return exec(`INSERT INTO emergency_contacts(grantor_id, grantee_id, sealed_key, wait_days, created_at, key_kind, requested_at) VALUES($1,$2,$3,0,now(),$4,$5) RETURNING id`, ownerID, grantee, seal, kind, at)
	}
	emNew, emOpen := grant(contactID, false, "account"), grant(readerID, true, "vault")
	gid, _ := e.st.SaveGroup(ctx, 0, "Group", "")
	gid2, _ := e.st.SaveGroup(ctx, 0, "Group 2", "")
	owner.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil)
	conn := exec(`INSERT INTO connections(origin, host, approved_by, created_at, updated_at) VALUES('https://f','f','a',now(),now()) RETURNING id`)
	svcPub, _, _ := vaultcrypto.NewKeyPair()
	svc := exec(`INSERT INTO service_users(connection_id, name, public_key, token_hash, created_at) VALUES($1,'FullZit',$2,'h',now()) RETURNING id`, conn, b64(svcPub))
	svcKey, _ := vaultcrypto.SealTo(svcPub, vkey, vaultcrypto.AADVaultKey(vid))
	ver := 1
	giveService := store.ServiceChange{ServiceID: svc, WrappedKey: svcKey, PublicKey: b64(svcPub), KeyVersion: &ver}
	owner.must("PUT", "/api/vaults/"+vid+"/services", giveService, nil)
	request := func(vault any, asked any) int64 {
		return exec(`INSERT INTO access_requests(user_id, vault_id, asked_id, rights, hours, reason, created_at) VALUES($1,$2,$3,'edit',1,'x',now()) RETURNING id`, contactID, vault, asked)
	}
	addMember(t, owner, vid, vkey, contact.email, "view", nil)
	reqDecide := request(vid, nil)
	reqOwn := exec(`INSERT INTO access_requests(user_id, asked_id, rights, hours, reason, created_at) VALUES($1,$2,'edit',1,'x',now()) RETURNING id`, ownerID, contactID)
	var x int64
	_ = e.st.Pool().QueryRow(ctx, `INSERT INTO unlock_keys(id, user_id, name, salt, wrapped) VALUES('unlock-key-of-owner',$1,'n','s','w') RETURNING 1`, ownerID).Scan(&x)
	_ = e.st.Pool().QueryRow(ctx, `INSERT INTO webauthn_credentials(id, user_id, name, public_key, alg) VALUES('key-of-owner',$1,'n','x',-7) RETURNING 1`, ownerID).Scan(&x)
	var session string
	if err := e.st.Pool().QueryRow(ctx, `INSERT INTO sessions(token_hash, user_id, stage, kind, created_at, last_seen, expires_at) VALUES(repeat('a',64),$1,'full','ext',now(),now(),now()+interval '1 day') RETURNING left(token_hash,16)`, ownerID).Scan(&session); err != nil {
		t.Fatal(err)
	}
	name, _ := vaultcrypto.Seal(vkey, []byte("New"), vaultcrypto.AADVaultName(vid))
	wk, _ := vaultcrypto.SealTo(strangerPub, vkey, vaultcrypto.AADVaultKey(vid))
	sealed := func(vault, id string) string { return owner.sealItem(vault, id, map[string]any{"name": "changed"}) }

	// ---- the routes
	type row struct {
		route string
		run   func(c *client) int
		// mayRead: a member who may only read is right to get an answer
		mayRead bool
		// by: who it belongs to when that is not the owner
		by *client
		// answer: what others get instead of 403 or 404; it tells them nothing
		// about the object, and nothing changes
		answer int
	}
	call := func(method, path string, body any) func(*client) int {
		return func(c *client) int { code, _ := c.do(method, path, body, nil); return code }
	}
	form := func(path string, v url.Values) func(*client) int { // done or "Not found." after a redirect
		return func(c *client) int {
			c.form(path, v)
			if _, page := c.get("/account"); strings.Contains(page, "Not found.") {
				return http.StatusNotFound
			}
			return http.StatusOK
		}
	}
	v, i := "/api/vaults/"+vid, "/api/items/"
	rows := []row{
		{route: "GET /api/files/{id}", run: call("GET", "/api/files/"+file, nil), mayRead: true},
		{route: "PUT /api/items/{item}/files/{id}", run: func(c *client) int { code, _ := c.raw("PUT", i+it+"/files/"+file2, blob); return code }},
		{route: "DELETE /api/files/{id}", run: call("DELETE", "/api/files/"+file, nil)},
		{route: "PUT /api/items/{id}", run: call("PUT", i+it, putItemReq{VaultID: vid, Revision: revs[it], Data: sealed(vid, it), KeyVersion: &ver})},
		{route: "POST /api/items/{id}/access", run: call("POST", i+it+"/access", map[string]string{"action": "shown"}), mayRead: true, answer: http.StatusNoContent},
		{route: "GET /api/items/{id}/access", run: call("GET", i+it+"/access", nil)},
		{route: "POST /api/items/{id}/restore", run: call("POST", i+trashed+"/restore", nil)},
		{route: "POST /api/items/{id}/trash", run: call("POST", i+trashed+"/trash", nil)},
		{route: "DELETE /api/items/{id}", run: call("DELETE", i+purged, nil)},
		{route: "POST /api/items/{id}/move", run: call("POST", i+moved+"/move", moveReq{VaultID: other, Data: sealed(other, moved), Revision: revs[moved], KeyVersion: &ver})},
		{route: "PUT /api/folders/{id}", run: call("PUT", "/api/folders/"+folder, putFolderReq{Data: fdata, Revision: fr.Revision}), answer: http.StatusConflict},
		{route: "DELETE /api/folders/{id}", run: call("DELETE", "/api/folders/"+folder, nil)},
		{route: "DELETE /api/sends/{id}", run: call("DELETE", "/api/sends/"+send, nil)},
		{route: "POST /api/unlock-keys/{id}/used", run: call("POST", "/api/unlock-keys/unlock-key-of-owner/used", nil)},
		{route: "POST /account/unlock/delete", run: form("/account/unlock/delete", url.Values{"id": {"unlock-key-of-owner"}})},
		{route: "POST /api/account/keys/remove", run: func(c *client) int {
			code, _ := c.do("POST", "/api/account/keys/remove", keyRemoveReq{ID: "key-of-owner", factorReq: c.proof(c.code())}, nil)
			return code
		}},
		{route: "POST /account/apps/{id}/rename", run: form(fmt.Sprintf("/account/apps/%d/rename", app), url.Values{"name": {"Renamed"}})},
		{route: "POST /api/account/apps/{id}/remove", run: func(c *client) int {
			code, _ := c.do("POST", fmt.Sprintf("/api/account/apps/%d/remove", app), c.proof(c.code()), nil)
			return code
		}},
		{route: "POST /account/sessions/{id}/signout", run: form("/account/sessions/"+session+"/signout", nil)},
		{route: "PUT /api/emergency/{id}/key", run: call("PUT", fmt.Sprintf("/api/emergency/%d/key", emNew), map[string]string{"sealed_key": seal})},
		{route: "POST /api/emergency/{id}/{action}", run: call("POST", fmt.Sprintf("/api/emergency/%d/request", emNew), nil), by: contact},
		{route: "POST /api/emergency/{id}/{action}", run: call("POST", fmt.Sprintf("/api/emergency/%d/approve", emNew), nil)},
		{route: "GET /api/emergency/{id}/vault", run: call("GET", fmt.Sprintf("/api/emergency/%d/vault", emNew), nil), by: contact},
		{route: "GET /api/emergency/{id}/files/{file}", run: call("GET", fmt.Sprintf("/api/emergency/%d/files/%s", emNew, pfile), nil), by: contact},
		{route: "POST /api/emergency/{id}/{action}", run: call("POST", fmt.Sprintf("/api/emergency/%d/reject", emNew), nil)},
		{route: "DELETE /api/emergency/{id}", run: call("DELETE", fmt.Sprintf("/api/emergency/%d", emNew), nil)},
		{route: "POST /api/requests/{id}/decide", run: call("POST", fmt.Sprintf("/api/requests/%d/decide", reqDecide), decideReq{Approve: true})},
		{route: "DELETE /api/requests/{id}", run: call("DELETE", fmt.Sprintf("/api/requests/%d", reqOwn), nil), answer: http.StatusConflict},
		{route: "GET /api/vaults/{id}/members", run: call("GET", v+"/members", nil), mayRead: true},
		{route: "PUT /api/vaults/{id}/members", run: call("PUT", v+"/members", store.MemberChange{UserID: strangerID, WrappedKey: wk, Rights: "view", KeyVersion: &ver})},
		{route: "DELETE /api/vaults/{id}/members/{user}", run: call("DELETE", fmt.Sprintf("%s/members/%d", v, strangerID), nil)},
		{route: "PUT /api/vaults/{id}/groups", run: call("PUT", v+"/groups", vaultGroupReq{GroupID: gid2, Rights: "view"})},
		{route: "DELETE /api/vaults/{id}/groups/{group}", run: call("DELETE", fmt.Sprintf("%s/groups/%d", v, gid), nil)},
		{route: "PUT /api/vaults/{id}/services", run: call("PUT", v+"/services", giveService)},
		{route: "DELETE /api/vaults/{id}/services/{service}", run: call("DELETE", fmt.Sprintf("%s/services/%d", v, svc), nil)},
		{route: "PUT /api/vaults/{id}", run: call("PUT", v, renameVaultReq{Data: name, KeyVersion: &ver})},
		{route: "POST /api/vaults/{id}/rotate", run: call("POST", v+"/rotate", store.Rotation{KeyVersion: 7, Data: name})},
		{route: "DELETE /api/vaults/{id}", run: call("DELETE", v, nil)},
	}

	// ---- no route is forgotten
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{
		// public parts of a secret link, a page of the guide, a download
		// everybody signed in may have, part of a hash
		"GET /docs/{page}": true, "GET /extensions/{file}": true, "GET /downloads/{file}": true, "GET /api/breach/{prefix}": true,
	}
	for _, r := range rows {
		known[r.route] = true
	}
	for _, m := range regexp.MustCompile(`\b(?:app|api)\("([A-Z]+ [^"]*\{[a-z]+\}[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		if !known[m[1]] {
			t.Errorf("%s names an object and has no row in this test", m[1])
		}
	}

	state := func() string {
		t.Helper()
		var b strings.Builder
		tables := store.Tables()
		sort.Strings(tables)
		for _, n := range tables {
			if n == "audit_log" || n == "sessions" || n == "login_blocks" {
				continue
			}
			var h *string
			if err := e.st.Pool().QueryRow(ctx, `SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) FROM `+n+` x`).Scan(&h); err != nil {
				t.Fatal(err)
			}
			if h != nil {
				b.WriteString(n + "=" + *h + "\n")
			}
		}
		var s int
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM sessions WHERE token_hash=repeat('a',64)`).Scan(&s)
		return b.String() + fmt.Sprint(s)
	}
	for _, p := range []struct {
		who string
		c   *client
	}{{"a user with no part in it", stranger}, {"a member who may read", reader}, {"a former member", former}, {"an administrator", admin}} {
		for _, r := range rows {
			if r.mayRead && p.c == reader {
				if code := r.run(p.c); code >= 300 {
					t.Errorf("%s as %s: %d", r.route, p.who, code)
				}
				continue
			}
			before := state()
			code := r.run(p.c)
			if code != http.StatusForbidden && code != http.StatusNotFound && code != r.answer {
				t.Errorf("%s as %s: %d", r.route, p.who, code)
			}
			if after := state(); after != before {
				t.Errorf("%s as %s changed something", r.route, p.who)
			}
		}
	}
	// the open grant is for the reader alone
	for _, c := range []*client{stranger, former, admin, owner, contact} {
		if code, _ := c.do("GET", fmt.Sprintf("/api/emergency/%d/vault", emOpen), nil, nil); code < 400 {
			t.Errorf("emergency access of the reader opened by %s", c.email)
		}
	}
	reader.must("GET", fmt.Sprintf("/api/emergency/%d/vault", emOpen), nil, nil)
	// the same requests work for the one they belong to
	for _, r := range rows {
		c := owner
		if r.by != nil {
			c = r.by
		}
		want := http.StatusOK
		if strings.HasSuffix(r.route, "/rotate") {
			want = http.StatusConflict // reaches the check of the key version
		}
		if code := r.run(c); code/100 != want/100 || want == http.StatusConflict && code != want {
			t.Errorf("%s as its owner: %d", r.route, code)
		}
	}
}
