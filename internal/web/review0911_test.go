package web

import (
	"context"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// A new account gets the policy's key derivation from its page, and the
// server refuses a cheaper one (a prelogin of an unknown address may
// answer with the older settings of some account).
func TestNewAccountPolicyKDF(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	p := e.srv.policy(ctx)
	p.KDF = vaultcrypto.KDF{Alg: "argon2id", M: 32 * 1024, T: 3, P: 1}
	if err := e.st.SetSetting(ctx, settingPolicy, p); err != nil {
		t.Fatal(err)
	}
	code, page := admin.form("/users/invite", url.Values{"email": {"carol@example.com"}, "role": {"user"}})
	m := regexp.MustCompile(`/invite/(pzi_[A-Za-z0-9_-]+)`).FindStringSubmatch(page)
	if code != http.StatusOK || m == nil {
		t.Fatalf("invite: %d", code)
	}
	u := e.client()
	code, page = u.get("/invite/" + m[1])
	k := regexp.MustCompile(`data-kdf="([^"]*)"`).FindStringSubmatch(page)
	if code != http.StatusOK || k == nil {
		t.Fatalf("invite page: %d", code)
	}
	var got vaultcrypto.KDF
	if err := json.Unmarshal([]byte(html.UnescapeString(k[1])), &got); err != nil || got != p.KDF {
		t.Fatalf("policy KDF on the page: %q %v", k[1], err)
	}
	// the test client derives with fastKDF, cheaper than the policy
	body := u.newAccount("carol@example.com", "Carol-Master-Password-1")
	body["invite"] = m[1]
	if code, out := u.do("POST", "/api/invite", body, nil); code != http.StatusBadRequest || !strings.Contains(out, "reload the page") {
		t.Fatalf("weaker key derivation accepted: %d %s", code, out)
	}
	if _, err := e.st.UserByEmail(ctx, "carol@example.com"); err == nil {
		t.Fatal("account created")
	}
	// the invitation still works with the policy's settings
	p.KDF = fastKDF
	_ = e.st.SetSetting(ctx, settingPolicy, p)
	u.must("POST", "/api/invite", body, nil)
}

// A user linked to an account of the identity provider is not signed in by
// a provider answer without a lasting account name (a transient NameID);
// an unlinked user still is.
func TestSSOWithoutSubjectForLinkedUser(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	e.inviteUser(admin, "dave@example.com", "Dave-Master-Password-22")
	bob, _ := e.st.UserByEmail(ctx, "bob@example.com")
	if err := e.st.LinkSSO(ctx, bob.ID, "saml idp bob"); err != nil {
		t.Fatal(err)
	}
	c := SSOSettings{Protocol: "saml", Label: "Company"}
	done := func(email string) string {
		r := httptest.NewRequest("GET", "/sso/saml/acs", nil)
		w := httptest.NewRecorder()
		e.srv.ssoDone(w, r, c, email, "", nil, false)
		return w.Header().Get("Location")
	}
	if to := done("bob@example.com"); to != "/login" {
		t.Fatalf("linked user signed in without a subject: %q", to)
	}
	if to := done("dave@example.com"); !strings.HasPrefix(to, "/login?sso=") {
		t.Fatalf("unlinked user: %q", to)
	}
}
