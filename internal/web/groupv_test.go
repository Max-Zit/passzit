package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// With four-eyes on, adding people to a group waits for a second
// administrator (the managers' browsers then seal vault keys to them);
// the audit log names who was added and removed.
func TestGroupMembersFourEyes(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	second := e.inviteAdmin(admin, "second@example.com", "Second-Master-Password-1")
	e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	gid, err := e.st.SaveGroup(ctx, 0, "Ops", "")
	if err != nil {
		t.Fatal(err)
	}
	adminID, _ := admin.directoryKey("admin@example.com")
	carolID, _ := admin.directoryKey("carol@example.com")
	p := DefaultPolicy
	p.KDF, p.FourEyes = fastKDF, true
	_ = e.st.SetSetting(ctx, settingPolicy, p)
	path := fmt.Sprintf("/groups/%d", gid)
	if code, _ := admin.form(path, url.Values{"name": {"Ops"}, "member": {itoa(adminID), itoa(carolID)}}); code != http.StatusSeeOther {
		t.Fatalf("held: %d", code)
	}
	if g, _ := e.st.Group(ctx, gid); len(g.Members) != 0 {
		t.Fatalf("added without approval: %v", g.Members)
	}
	list, _ := e.st.Approvals(ctx)
	var held *store.Approval
	for i := range list {
		if list[i].Action == "group.members" && list[i].Status == "pending" {
			held = &list[i]
		}
	}
	if held == nil || !strings.Contains(held.Summary, "admin@example.com") || !strings.Contains(held.Summary, "carol@example.com") {
		t.Fatalf("held request %+v", held)
	}
	// the requester cannot approve it, the second administrator can
	admin.form(fmt.Sprintf("/approvals/%d/approve", held.ID), nil)
	if g, _ := e.st.Group(ctx, gid); len(g.Members) != 0 {
		t.Fatal("approved by the requester")
	}
	second.form(fmt.Sprintf("/approvals/%d/approve", held.ID), nil)
	if g, _ := e.st.Group(ctx, gid); len(g.Members) != 2 {
		t.Fatalf("members after the approval: %v", g.Members)
	}
	entries, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "group.update"})
	if len(entries) == 0 || !strings.Contains(entries[0].Detail, "added: admin@example.com (id ") || !strings.Contains(entries[0].Detail, "carol@example.com") ||
		!strings.Contains(entries[0].Detail, "removed: none") {
		t.Fatalf("audit %+v", entries)
	}
	// taking someone out or renaming does not wait
	if code, _ := admin.form(path, url.Values{"name": {"Ops team"}, "member": {itoa(carolID)}}); code != http.StatusSeeOther {
		t.Fatalf("removal: %d", code)
	}
	if g, _ := e.st.Group(ctx, gid); len(g.Members) != 1 || g.Name != "Ops team" {
		t.Fatalf("after the removal %+v", g)
	}
	entries, _ = e.st.AuditEntries(ctx, store.AuditFilter{Query: "group.update"})
	if !strings.Contains(entries[0].Detail, "added: none; removed: admin@example.com") {
		t.Fatalf("audit of the removal %q", entries[0].Detail)
	}
}

// A manager with temporary or time-limited rights who is in a group cannot
// give that group rights: once their own access ended, the group would
// give it back for good.
func TestTemporaryManagerOwnGroupDirect(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	dave := e.inviteUser(admin, "dave@example.com", "Dave-Master-Password-44")
	vid, vkey := sharedVault(t, admin, "Ops")
	bobID := addMember(t, admin, vid, vkey, "bob@example.com", "view", nil)
	until := e.clock.Add(48 * time.Hour)
	daveID := addMember(t, admin, vid, vkey, "dave@example.com", "manage", &until)
	adminID, _ := admin.directoryKey("admin@example.com")
	gid, err := e.st.SaveGroup(ctx, 0, "Ops team", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bobID, daveID, adminID}); err != nil {
		t.Fatal(err)
	}
	other, err := e.st.SaveGroup(ctx, 0, "Others", "")
	if err != nil {
		t.Fatal(err)
	}
	// bob: direct membership, temporary manage from an approved request
	grantTemporary(t, bob, admin, vid, "manage", 1)
	if code, _ := bob.do("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil); code != http.StatusForbidden {
		t.Fatalf("temporary manager, own group: %d", code)
	}
	// dave: manage until a date
	if code, _ := dave.do("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil); code != http.StatusForbidden {
		t.Fatalf("time-limited manager, own group: %d", code)
	}
	// another group neither: its access has no end; a permanent manager may
	if code, _ := dave.do("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: other, Rights: "view"}, nil); code != http.StatusForbidden {
		t.Fatalf("time-limited manager, another group: %d", code)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil)
}

// Deleting a user keeps the files they attached to items of shared vaults
// (for the other members); they count toward nobody's storage then.
func TestDeletedUserKeepsSharedFiles(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, vkey := sharedVault(t, admin, "Ops")
	bobID := addMember(t, admin, vid, vkey, "bob@example.com", "edit", nil)
	bob.sync(0)
	item := newUUID()
	bob.must("PUT", "/api/items/"+item, putItemReq{VaultID: vid, Data: bob.sealItem(vid, item, map[string]any{"name": "router"})}, nil)
	blob := vaultcrypto.Random(1000)
	blob[0] = 1
	f := newUUID()
	if code, out := bob.raw("PUT", "/api/items/"+item+"/files/"+f, blob); code != http.StatusOK {
		t.Fatalf("upload: %d %s", code, out)
	}
	// a file in bob's own vault goes with it
	pv := bob.personal()
	pitem := newUUID()
	bob.must("PUT", "/api/items/"+pitem, putItemReq{VaultID: pv, Data: bob.sealItem(pv, pitem, map[string]any{"name": "mine"})}, nil)
	pf := newUUID()
	if code, _ := bob.raw("PUT", "/api/items/"+pitem+"/files/"+pf, blob); code != http.StatusOK {
		t.Fatal("upload to the own vault")
	}
	if code, _ := admin.form(fmt.Sprintf("/users/%d/delete", bobID), url.Values{"confirm": {"bob@example.com"}}); code != http.StatusSeeOther {
		t.Fatalf("delete bob: %d", code)
	}
	if code, out := admin.raw("GET", "/api/files/"+f, nil); code != http.StatusOK || len(out) != len(blob) {
		t.Fatalf("the shared file after deleting its owner: %d", code)
	}
	var st map[string]int64
	admin.must("GET", "/api/storage", nil, &st)
	if st["used"] != 0 {
		t.Fatalf("the file counts toward the manager: %v", st)
	}
	// the manager may still remove it
	admin.must("DELETE", "/api/files/"+f, nil, nil)
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM attachments WHERE id=$1`, pf).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the personal file is left: %d %v", n, err)
	}
}

// Items sealed with an older vault key are refused when the client names
// the key version (new, batch, move); clients that name none still work.
func TestItemKeyVersion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	vid, _ := sharedVault(t, admin, "Ops")
	admin.sync(0)
	v1, v2 := 1, 2
	staleKey := func(code int, body string) bool {
		return code == http.StatusConflict && strings.Contains(body, `"stale_key"`)
	}
	a := newUUID()
	admin.must("PUT", "/api/items/"+a, putItemReq{VaultID: vid, Data: admin.sealItem(vid, a, map[string]any{"name": "a"}), KeyVersion: &v1}, nil)
	b := newUUID()
	if code, body := admin.do("PUT", "/api/items/"+b, putItemReq{VaultID: vid, Data: admin.sealItem(vid, b, map[string]any{"name": "b"}), KeyVersion: &v2}, nil); !staleKey(code, body) {
		t.Fatalf("wrong key version: %d %s", code, body)
	}
	// an older client without a version
	admin.must("PUT", "/api/items/"+b, putItemReq{VaultID: vid, Data: admin.sealItem(vid, b, map[string]any{"name": "b"})}, nil)
	c := newUUID()
	batch := batchReq{Items: []store.NewItem{{ID: c, VaultID: vid, Data: admin.sealItem(vid, c, map[string]any{"name": "c"}), KeyVersion: &v2}}}
	if code, body := admin.do("POST", "/api/items", batch, nil); !staleKey(code, body) {
		t.Fatalf("batch with a wrong key version: %d %s", code, body)
	}
	// the key changes: the old version is refused now
	adminID, _ := admin.directoryKey("admin@example.com")
	nkey := vaultcrypto.Random(32)
	nname, _ := vaultcrypto.Seal(nkey, []byte("Ops"), vaultcrypto.AADVaultName(vid))
	nself, _ := vaultcrypto.SealTo(admin.keys.public, nkey, vaultcrypto.AADVaultKey(vid))
	old := admin.vaults[vid]
	admin.vaults[vid] = nkey
	revs := admin.revisions()
	admin.vaults[vid] = nkey
	rot := store.Rotation{KeyVersion: 1, Data: nname, Members: map[int64]string{adminID: nself}}
	for _, id := range []string{a, b} {
		rot.Items = append(rot.Items, store.RotatedItem{ID: id, Data: admin.sealItem(vid, id, map[string]any{"name": id}), Revision: revs[id]})
	}
	admin.must("POST", "/api/vaults/"+vid+"/rotate", rot, nil)
	admin.vaults[vid] = old
	if code, body := admin.do("PUT", "/api/items/"+c, putItemReq{VaultID: vid, Data: admin.sealItem(vid, c, map[string]any{"name": "c"}), KeyVersion: &v1}, nil); !staleKey(code, body) {
		t.Fatalf("new item with the replaced key: %d %s", code, body)
	}
	pv := admin.personal()
	p := newUUID()
	var pr revResp
	admin.must("PUT", "/api/items/"+p, putItemReq{VaultID: pv, Data: admin.sealItem(pv, p, map[string]any{"name": "p"}), KeyVersion: &v1}, &pr)
	if code, body := admin.do("POST", "/api/items/"+p+"/move", moveReq{VaultID: vid, Data: admin.sealItem(vid, p, map[string]any{"name": "p"}), Revision: pr.Revision, KeyVersion: &v1}, nil); !staleKey(code, body) {
		t.Fatalf("move with the replaced key: %d %s", code, body)
	}
	admin.vaults[vid] = nkey
	admin.must("POST", "/api/items/"+p+"/move", moveReq{VaultID: vid, Data: admin.sealItem(vid, p, map[string]any{"name": "p"}), Revision: pr.Revision, KeyVersion: &v2}, nil)
	admin.must("POST", "/api/items", batchReq{Items: []store.NewItem{{ID: c, VaultID: vid, Data: admin.sealItem(vid, c, map[string]any{"name": "c"}), KeyVersion: &v2}}}, nil)
	// the re-key request limit: for managers only
	if l, err := e.st.RotationLimit(ctx, adminID, vid); err != nil || l < 1<<20 || l >= 64<<20 {
		t.Fatalf("limit %d %v", l, err)
	}
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bobID := addMember(t, admin, vid, nkey, "bob@example.com", "edit", nil)
	if _, err := e.st.RotationLimit(ctx, bobID, vid); !errors.Is(err, store.ErrForbidden) {
		t.Fatalf("limit for an editor: %v", err)
	}
	if code, _ := bob.do("POST", "/api/vaults/"+vid+"/rotate", rot, nil); code != http.StatusForbidden {
		t.Fatalf("rotation by an editor: %d", code)
	}
}
