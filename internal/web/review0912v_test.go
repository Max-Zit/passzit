package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// lastAudit returns the newest audit entry of an action.
func lastAudit(t *testing.T, e *env, action string) store.AuditEntry {
	t.Helper()
	list, err := e.st.AuditEntries(context.Background(), store.AuditFilter{Query: action})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range list {
		if a.Action == action {
			return a
		}
	}
	t.Fatalf("no audit entry %s", action)
	return store.AuditEntry{}
}

// Editing a member with temporary rights keeps them: older clients send the
// rights in effect, the web vault the rights that come back at the end.
// Ending them is a separate, explicit change. The audit log names the
// rights as stored.
func TestTemporaryRightsKeptOnEdit(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	vid, vkey := sharedVault(t, admin, "Ops")
	bobID := addMember(t, admin, vid, vkey, "bob@example.com", "use", nil)
	grantTemporary(t, bob, admin, vid, "edit", 4)

	end := e.clock.Add(72 * time.Hour)
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, Rights: "edit", ExpiresAt: &end}, nil)
	if m := memberOf(t, admin, vid, "bob@example.com"); m.Rights != "edit" || m.BaseRights != "use" || m.RightsUntil == nil || m.ExpiresAt == nil {
		t.Fatalf("an end date made the temporary rights permanent: %+v", m)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, Rights: "view", ExpiresAt: &end}, nil)
	if m := memberOf(t, admin, vid, "bob@example.com"); m.Rights != "edit" || m.BaseRights != "view" || m.RightsUntil == nil {
		t.Fatalf("new rights for after the end: %+v", m)
	}
	a := lastAudit(t, e, "vault.member")
	if !strings.Contains(a.Detail, fmt.Sprintf("rights of user %d set to edit until ", bobID)) || !strings.Contains(a.Detail, ", then view") || !strings.Contains(a.Detail, "access until") {
		t.Fatalf("audit %q", a.Detail)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, Rights: "view", EndTemporary: true}, nil)
	if m := memberOf(t, admin, vid, "bob@example.com"); m.Rights != "view" || m.BaseRights != "" || m.RightsUntil != nil || m.ExpiresAt != nil {
		t.Fatalf("ending the temporary rights: %+v", m)
	}
	if a := lastAudit(t, e, "vault.member"); !strings.Contains(a.Detail, "set to view; temporary rights ended") {
		t.Fatalf("audit %q", a.Detail)
	}

	// through a group the rights come from the group, whatever is asked
	gid, err := e.st.SaveGroup(ctx, 0, "Readers", "")
	if err != nil {
		t.Fatal(err)
	}
	carolID, carolPub := admin.directoryKey("carol@example.com")
	if err := e.st.SetGroupMembers(ctx, gid, []int64{carolID}); err != nil {
		t.Fatal(err)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil)
	wk, _ := vaultcrypto.SealTo(carolPub, vkey, vaultcrypto.AADVaultKey(vid))
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: carolID, WrappedKey: wk, GroupID: &gid, Rights: "manage"}, nil)
	if a := lastAudit(t, e, "vault.member"); !strings.Contains(a.Detail, fmt.Sprintf("user %d added with rights view through group %d", carolID, gid)) {
		t.Fatalf("audit of a group membership %q", a.Detail)
	}
}

// A manager whose rights are temporary or end on a date cannot turn them
// into lasting power: no manage rights for others, no changes to other
// managers, no deleting the vault; what they give ends with their rights.
func TestLimitedManager(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	carol := e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	dave := e.inviteUser(admin, "dave@example.com", "Dave-Master-Password-44")
	vid, vkey := sharedVault(t, admin, "Ops")
	addMember(t, admin, vid, vkey, "bob@example.com", "view", nil)
	carolID := addMember(t, admin, vid, vkey, "carol@example.com", "view", nil)
	adminID, _ := admin.directoryKey("admin@example.com")
	grantTemporary(t, bob, admin, vid, "manage", 2)
	bobEnd := memberOf(t, admin, vid, "bob@example.com").RightsUntil
	if bobEnd == nil {
		t.Fatal("bob has no temporary rights")
	}

	if code, body := bob.do("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: carolID, Rights: "manage"}, nil); code != http.StatusForbidden || !strings.Contains(body, "limited_manager") {
		t.Fatalf("manage rights from a temporary manager: %d %s", code, body)
	}
	// more rights last only until bob's end
	bob.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: carolID, Rights: "edit"}, nil)
	if m := memberOf(t, admin, vid, "carol@example.com"); m.Rights != "edit" || m.BaseRights != "view" || m.RightsUntil == nil || m.RightsUntil.After(*bobEnd) {
		t.Fatalf("raised by a temporary manager: %+v", m)
	}
	// a new member only until then too
	addMember(t, bob, vid, vkey, "dave@example.com", "view", nil)
	if m := memberOf(t, admin, vid, "dave@example.com"); m.ExpiresAt == nil || m.ExpiresAt.After(*bobEnd) {
		t.Fatalf("added by a temporary manager: %+v", m)
	}
	// managers, the vault and groups are out of reach
	if code, _ := bob.do("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: adminID, Rights: "view"}, nil); code != http.StatusForbidden {
		t.Fatalf("demoting the permanent manager: %d", code)
	}
	if code, _ := bob.do("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, adminID), nil, nil); code != http.StatusForbidden {
		t.Fatalf("removing a manager: %d", code)
	}
	if code, _ := bob.do("DELETE", "/api/vaults/"+vid, nil, nil); code != http.StatusForbidden {
		t.Fatalf("deleting the vault: %d", code)
	}
	gid, err := e.st.SaveGroup(ctx, 0, "Ops team", "")
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := bob.do("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil); code != http.StatusForbidden {
		t.Fatalf("manage rights for a group: %d", code)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "manage"}, nil)
	if code, _ := bob.do("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil); code != http.StatusForbidden {
		t.Fatalf("demoting a managing group: %d", code)
	}
	if code, _ := bob.do("DELETE", fmt.Sprintf("/api/vaults/%s/groups/%d", vid, gid), nil, nil); code != http.StatusForbidden {
		t.Fatalf("removing a managing group: %d", code)
	}
	// approvals: no manage rights, and no longer than bob's own
	var made map[string]int64
	dave.must("POST", "/api/requests", store.NewAccessRequest{VaultID: vid, Rights: "edit", Hours: 8, Reason: "migration"}, &made)
	bob.must("POST", "/api/requests/"+itoa(made["id"])+"/decide", decideReq{Approve: true}, nil)
	if m := memberOf(t, admin, vid, "dave@example.com"); m.Rights != "edit" || m.RightsUntil == nil || m.RightsUntil.After(*bobEnd) {
		t.Fatalf("approved by a temporary manager: %+v", m)
	}
	carol.must("POST", "/api/requests", store.NewAccessRequest{VaultID: vid, Rights: "manage", Hours: 8, Reason: "holiday cover"}, &made)
	if code, _ := bob.do("POST", "/api/requests/"+itoa(made["id"])+"/decide", decideReq{Approve: true}, nil); code != http.StatusForbidden {
		t.Fatalf("manage rights approved by a temporary manager: %d", code)
	}
	// a permanent manager may do all of it
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: carolID, Rights: "manage", EndTemporary: true}, nil)
	if m := memberOf(t, admin, vid, "carol@example.com"); m.Rights != "manage" || m.RightsUntil != nil {
		t.Fatalf("carol %+v", m)
	}
}

// Access through a group is not taken away alone (the group would give it
// back at once): neither by a manager nor by leaving.
func TestGroupAccessNotRemovedAlone(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, vkey := sharedVault(t, admin, "Ops")
	gid, err := e.st.SaveGroup(ctx, 0, "Ops team", "")
	if err != nil {
		t.Fatal(err)
	}
	bobID, bobPub := admin.directoryKey("bob@example.com")
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bobID}); err != nil {
		t.Fatal(err)
	}
	admin.must("PUT", "/api/vaults/"+vid+"/groups", vaultGroupReq{GroupID: gid, Rights: "view"}, nil)
	wk, _ := vaultcrypto.SealTo(bobPub, vkey, vaultcrypto.AADVaultKey(vid))
	admin.must("PUT", "/api/vaults/"+vid+"/members", store.MemberChange{UserID: bobID, WrappedKey: wk, GroupID: &gid}, nil)
	path := fmt.Sprintf("/api/vaults/%s/members/%d", vid, bobID)
	if code, body := bob.do("DELETE", path, nil, nil); code != http.StatusConflict || !strings.Contains(body, "group_member") {
		t.Fatalf("leaving a group's vault: %d %s", code, body)
	}
	if code, _ := admin.do("DELETE", path, nil, nil); code != http.StatusConflict {
		t.Fatalf("removing a group member: %d", code)
	}
	var pending []store.Pending
	admin.must("GET", "/api/vaults/pending", nil, &pending)
	if len(pending) != 0 {
		t.Fatalf("pending after the refused removals: %+v", pending)
	}
	memberOf(t, admin, vid, "bob@example.com")
}

// A rename names the key it sealed the name with; one sealed with a
// replaced key is refused (the name could not be opened any more).
func TestRenameVaultKeyVersion(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	vid, vkey := sharedVault(t, admin, "Ops")
	var ver int
	for _, v := range admin.sync(0).Vaults {
		if v.ID == vid {
			ver = v.KeyVersion
		}
	}
	name, _ := vaultcrypto.Seal(vkey, []byte("Ops 2"), vaultcrypto.AADVaultName(vid))
	if code, _ := admin.do("PUT", "/api/vaults/"+vid, renameVaultReq{Data: name}, nil); code != http.StatusBadRequest {
		t.Fatalf("rename without a key version: %d", code)
	}
	old := ver - 1
	if code, body := admin.do("PUT", "/api/vaults/"+vid, renameVaultReq{Data: name, KeyVersion: &old}, nil); code != http.StatusConflict || !strings.Contains(body, "stale_key") {
		t.Fatalf("rename with an old key: %d %s", code, body)
	}
	admin.must("PUT", "/api/vaults/"+vid, renameVaultReq{Data: name, KeyVersion: &ver}, nil)
}

// Trash, restore, purge and moves of items in shared vaults are in the
// audit log with the vault; the personal vault's are not.
func TestSharedItemChangesAudited(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	vid, vkey := sharedVault(t, admin, "Ops")
	addMember(t, admin, vid, vkey, "bob@example.com", "edit", nil)
	pv := bob.personal()
	item := newUUID()
	bob.must("PUT", "/api/items/"+item, putItemReq{VaultID: vid, Data: bob.sealItem(vid, item, map[string]any{"name": "router"})}, nil)
	bob.must("POST", "/api/items/"+item+"/trash", nil, nil)
	bob.must("POST", "/api/items/"+item+"/restore", nil, nil)
	bob.must("POST", "/api/items/"+item+"/trash", nil, nil)
	bob.must("DELETE", "/api/items/"+item, nil, nil)
	for _, action := range []string{"item.trash", "item.restore", "item.purge"} {
		if a := lastAudit(t, e, action); a.Target != "vault:"+vid || !strings.Contains(a.Detail, item) || a.Username != "bob@example.com" {
			t.Fatalf("%s: %+v", action, a)
		}
	}
	// moved from the personal vault into the shared one
	own := newUUID()
	var rev revResp
	bob.must("PUT", "/api/items/"+own, putItemReq{VaultID: pv, Data: bob.sealItem(pv, own, map[string]any{"name": "mine"})}, &rev)
	bob.must("POST", "/api/items/"+own+"/trash", nil, nil)
	bob.must("POST", "/api/items/"+own+"/restore", nil, nil)
	if a := lastAudit(t, e, "item.trash"); strings.Contains(a.Detail, own) {
		t.Fatal("a personal item is in the audit log")
	}
	for _, it := range bob.sync(0).Items {
		if it.ID == own {
			rev.Revision = it.Revision
		}
	}
	bob.must("POST", "/api/items/"+own+"/move", moveReq{VaultID: vid, Data: bob.sealItem(vid, own, map[string]any{"name": "mine"}), Revision: rev.Revision}, nil)
	if a := lastAudit(t, e, "item.move"); a.Target != "vault:"+vid || !strings.Contains(a.Detail, "from vault "+pv+" to vault "+vid) {
		t.Fatalf("move: %+v", a)
	}
}

// The re-key request of a small vault is small (no 64 MB floor), and large
// bodies are read a few at a time across the server.
func TestRotationBodyLimits(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	vid, vkey := sharedVault(t, admin, "Ops")
	adminID, _ := admin.directoryKey("admin@example.com")
	name, _ := vaultcrypto.Seal(vkey, []byte("Ops"), vaultcrypto.AADVaultName(vid))
	big := store.Rotation{Data: name, Members: map[int64]string{adminID: strings.Repeat("A", 3<<20)}}
	if code, _ := admin.do("POST", "/api/vaults/"+vid+"/rotate", big, nil); code != http.StatusBadRequest {
		t.Fatalf("3 MB re-key of an empty vault: %d", code)
	}
	// all slots for large bodies taken: an import batch waits, then is refused
	old := bigBodyWait
	bigBodyWait = 50 * time.Millisecond
	defer func() { bigBodyWait = old }()
	for range bigBodySlots {
		bigBodies <- struct{}{}
	}
	large := []byte(`{"items":[]` + strings.Repeat(" ", bigBodySize) + `}`)
	code, body := admin.raw("POST", "/api/items", large)
	small, _ := admin.do("POST", "/api/items", batchReq{}, nil)
	for range bigBodySlots {
		<-bigBodies
	}
	if code != http.StatusServiceUnavailable || !strings.Contains(string(body), "busy") {
		t.Fatalf("large body without a slot: %d %s", code, body)
	}
	if small != http.StatusBadRequest {
		t.Fatalf("a small import needs no slot: %d", small)
	}
	if len(userSlots.n) != 0 {
		t.Fatalf("slots of users left: %v", userSlots.n)
	}
	// one person's slots are half of them
	userSlots.n[strconv.Itoa(bigBodySlots)+"|"+strconv.FormatInt(adminID, 10)] = bigBodySlots / 2
	code, _ = admin.raw("POST", "/api/items", large)
	delete(userSlots.n, strconv.Itoa(bigBodySlots)+"|"+strconv.FormatInt(adminID, 10))
	if code != http.StatusServiceUnavailable {
		t.Fatalf("more than one person's share: %d", code)
	}
	// a free slot: the (empty, so refused) batch is read
	if code, _ := admin.do("POST", "/api/items", batchReq{}, nil); code != http.StatusBadRequest {
		t.Fatalf("with a free slot: %d", code)
	}
}

// Files keep counting toward their uploader after leaving the vault, so
// leaving cannot free the quota again and again.
func TestStorageKeptAfterLeaving(t *testing.T) {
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
	if code, out := bob.raw("PUT", "/api/items/"+item+"/files/"+newUUID(), blob); code != http.StatusOK {
		t.Fatalf("upload: %d %s", code, out)
	}
	var st map[string]int64
	bob.must("GET", "/api/storage", nil, &st)
	if st["used"] != int64(len(blob)) {
		t.Fatalf("storage %v", st)
	}
	bob.must("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, bobID), nil, nil)
	bob.must("GET", "/api/storage", nil, &st)
	if st["used"] != int64(len(blob)) {
		t.Fatalf("leaving a vault must not free the quota: %v", st)
	}
}

// A move counts toward the item limit of the target vault.
func TestMoveIntoFullVault(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	vid, _ := sharedVault(t, admin, "Ops")
	pv := admin.personal()
	if _, err := e.st.Pool().Exec(ctx, `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at)
		SELECT gen_random_uuid(), $1, 'x', nextval('revisions'), now(), now() FROM generate_series(1, $2::int)`, vid, store.MaxItems); err != nil {
		t.Fatal(err)
	}
	item := newUUID()
	var rev revResp
	admin.must("PUT", "/api/items/"+item, putItemReq{VaultID: pv, Data: admin.sealItem(pv, item, map[string]any{"name": "x"})}, &rev)
	if code, body := admin.do("POST", "/api/items/"+item+"/move", moveReq{VaultID: vid, Data: admin.sealItem(vid, item, map[string]any{"name": "x"}), Revision: rev.Revision}, nil); code != http.StatusBadRequest || !strings.Contains(body, "full") {
		t.Fatalf("move into a full vault: %d %s", code, body)
	}
}

// At most five emergency contacts, also when they are added at once.
func TestEmergencyLimitConcurrent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	adminID, _ := admin.directoryKey("admin@example.com")
	var ids []int64
	var keys [][]byte
	for i := range 8 {
		email := fmt.Sprintf("u%d@example.com", i)
		e.inviteUser(admin, email, "User-Master-Password-0"+itoa(int64(i)))
		id, pub := admin.directoryKey(email)
		ids = append(ids, id)
		keys = append(keys, pub)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range ids {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sealed, _ := vaultcrypto.SealTo(keys[i], vaultcrypto.Random(32), "x")
			if err := e.st.AddEmergency(ctx, adminID, ids[i], sealed, store.EmergencyKeyVault, 1); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	list, err := e.st.EmergencyContacts(ctx, adminID)
	if err != nil || ok != 5 || len(list) != 5 {
		t.Fatalf("added %d, stored %d (%v)", ok, len(list), err)
	}
}

// Two managers disabled at the same time cannot leave a shared vault
// without a permanent manager.
func TestDisableManagersConcurrently(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-3")
	vid, vkey := sharedVault(t, admin, "Ops")
	bobID := addMember(t, admin, vid, vkey, "bob@example.com", "manage", nil)
	carolID := addMember(t, admin, vid, vkey, "carol@example.com", "manage", nil)
	adminID, _ := admin.directoryKey("admin@example.com")
	admin.must("DELETE", fmt.Sprintf("/api/vaults/%s/members/%d", vid, adminID), nil, nil)
	for round := range 10 {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i, id := range []int64{bobID, carolID} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = e.st.UpdateUser(ctx, id, "", store.RoleUser, true)
			}()
		}
		wg.Wait()
		if errs[0] == nil && errs[1] == nil {
			t.Fatalf("round %d: both managers disabled", round)
		}
		for _, err := range errs {
			if err != nil && !errors.Is(err, store.ErrLastManagerOfVault) {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		for _, id := range []int64{bobID, carolID} {
			if err := e.st.UpdateUser(ctx, id, "", store.RoleUser, false); err != nil {
				t.Fatal(err)
			}
		}
	}
}
