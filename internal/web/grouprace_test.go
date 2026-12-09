package web

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
)

// TestGroupSaveDuringDelete: saving the members of a group while it is
// deleted gives 303 or 404, never 500. The OWASP ZAP scan of 0.9.11 found a
// 500 (foreign key of group_members) when the delete came between the
// check and the insert.
func TestGroupSaveDuringDelete(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	ctx := context.Background()
	u, err := e.st.UserByEmail(ctx, admin.email)
	if err != nil {
		t.Fatal(err)
	}
	member := strconv.FormatInt(u.ID, 10)
	for i := 0; i < 15; i++ {
		gid, err := e.st.SaveGroup(ctx, 0, "Race "+strconv.Itoa(i), "")
		if err != nil {
			t.Fatal(err)
		}
		path := "/groups/" + strconv.FormatInt(gid, 10)
		var wg sync.WaitGroup
		var saveCode, delCode int
		wg.Add(2)
		go func() {
			defer wg.Done()
			saveCode, _ = admin.form(path, url.Values{"name": {"Race " + strconv.Itoa(i)}, "member": {member}})
		}()
		go func() {
			defer wg.Done()
			delCode, _ = admin.form(path+"/delete", nil)
		}()
		wg.Wait()
		if saveCode != http.StatusSeeOther && saveCode != http.StatusNotFound {
			t.Fatalf("round %d: save %d", i, saveCode)
		}
		if delCode != http.StatusSeeOther {
			t.Fatalf("round %d: delete %d", i, delCode)
		}
	}
	// a group that is gone: 404
	if code, _ := admin.form("/groups/999999", url.Values{"name": {"Gone"}, "member": {member}}); code != http.StatusNotFound {
		t.Fatalf("missing group: %d", code)
	}
}
