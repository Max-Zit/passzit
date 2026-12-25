package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Tests of the review for 0.9.15 (outside the FullZit connection).

// A sign-in without a group list takes no groups away before the provider
// sent one at all; afterwards it means "in no group".
func TestSSOGroupsNeverSent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	bob, _ := e.st.UserByEmail(ctx, "bob@example.com")
	gid, err := e.st.SaveGroup(ctx, 0, "Ops", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetGroupMembers(ctx, gid, []int64{bob.ID}); err != nil {
		t.Fatal(err)
	}
	c := SSOSettings{Protocol: "oidc", Issuer: "https://idp", SyncGroups: true}
	if err := e.st.SetSetting(ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	signIn := func(groups []string, sent bool) int {
		w := httptest.NewRecorder()
		e.srv.ssoDone(w, httptest.NewRequest("GET", "/x", nil), c, "bob@example.com", "", groups, !e.srv.groupsKnown(ctx, c, sent))
		if msg := e.srv.directoryCheck(confirmedRequest(w), bob, true); msg != "" {
			t.Fatal(msg)
		}
		g, _ := e.st.Group(ctx, gid)
		return len(g.Members)
	}
	if signIn(nil, false) != 1 {
		t.Fatal("a provider that never sent groups took the group away")
	}
	if signIn([]string{"Ops"}, true) != 1 {
		t.Fatal("the group sent")
	}
	if signIn(nil, false) != 0 {
		t.Fatal("left out after it was sent before: still in the group")
	}
}

// The setup of a second factor does not test codes of an account that has one.
func TestEnrollOnlyWithoutSecondFactor(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	c := e.client()
	auth, _ := c.authKey(admin.email, admin.pw)
	c.must("POST", "/api/login", loginReq{Email: admin.email, Auth: auth}, nil)
	for _, code := range []string{"000000", admin.code()} {
		if st, _ := c.do("POST", "/api/login/enroll", codeReq{Code: code}, nil); st != http.StatusConflict {
			t.Fatalf("enroll: %d", st)
		}
	}
}

// One person's password hashes for secret links do not fill the queue of
// the sign-ins.
func TestSendHashesPerUser(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	hashGates.mu.Lock()
	hashGates.n["user:1"] = hashesPerUser
	hashGates.mu.Unlock()
	q := createSendReq{ID: newUUID(), Data: b64(vaultcrypto.Random(64)), Auth: b64(vaultcrypto.Random(32)), MaxViews: 1, Hours: 1}
	st, _ := admin.do("POST", "/api/sends", q, nil)
	hashGates.mu.Lock()
	delete(hashGates.n, "user:1")
	hashGates.mu.Unlock()
	if st != http.StatusServiceUnavailable {
		t.Fatalf("a third hash at once: %d", st)
	}
}
