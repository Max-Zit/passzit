package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Tests of the admin API (/api/v1/) for central consoles (FullZit).

var adminTokenRe = regexp.MustCompile(`pza_[A-Za-z0-9_-]{43}`)

// apiReq sends a request with an optional bearer token and returns the
// status, the WWW-Authenticate header and the body (no redirects).
func (e *env) apiReq(method, path, tok string) (int, string, string) {
	e.t.Helper()
	req, _ := http.NewRequest(method, e.ts.URL+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := hc.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), string(raw)
}

func v1Code(t *testing.T, body string) string {
	t.Helper()
	var e v1Error
	if err := json.Unmarshal([]byte(body), &e); err != nil || e.Error.Code == "" {
		t.Fatalf("not the v1 error format: %s", body)
	}
	return e.Error.Code
}

// makeAdminToken makes a token through the settings page.
func makeAdminToken(t *testing.T, admin *client, addrs string) string {
	t.Helper()
	code, page := admin.form("/settings/api", url.Values{"name": {"FullZit"}, "days": {"90"}, "addrs": {addrs}, "code": {admin.code()}})
	tok := adminTokenRe.FindString(page)
	if code != http.StatusOK || tok == "" {
		t.Fatalf("make token: %d", code)
	}
	return tok
}

func TestAdminAPITokenAndEndpoints(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()

	// making a token needs a current authenticator code and addresses
	if code, page := admin.form("/settings/api", url.Values{"name": {"x"}, "days": {"90"}, "addrs": {"127.0.0.1"}, "code": {"000000"}}); code != http.StatusBadRequest || adminTokenRe.MatchString(page) {
		t.Fatalf("wrong code: %d", code)
	}
	if code, _ := admin.form("/settings/api", url.Values{"name": {"x"}, "days": {"90"}, "addrs": {""}, "code": {admin.code()}}); code != http.StatusBadRequest {
		t.Fatalf("no addresses: %d", code)
	}
	if code, _ := admin.form("/settings/api", url.Values{"name": {"x"}, "days": {"90"}, "addrs": {"0.0.0.0/0"}, "code": {admin.code()}}); code != http.StatusBadRequest {
		t.Fatalf("every address: %d", code)
	}
	if code, _ := admin.form("/settings/api", url.Values{"name": {"x"}, "days": {"7"}, "addrs": {"127.0.0.1"}, "code": {admin.code()}}); code != http.StatusBadRequest {
		t.Fatalf("free lifetime: %d", code)
	}
	tok := makeAdminToken(t, admin, "127.0.0.1\n10.0.0.0/8")
	// the token is shown once; the list has only its start
	if _, page := admin.get("/settings/api"); strings.Contains(page, tok) || !strings.Contains(page, tok[:10]) {
		t.Fatal("token on the list page, or its prefix missing")
	}
	var stored string
	if err := e.st.Pool().QueryRow(ctx, `SELECT token_hash FROM admin_tokens`).Scan(&stored); err != nil || strings.Contains(stored, tok[4:]) {
		t.Fatal("token stored in plain form")
	}

	// no token: 401 with a Bearer challenge, also for unknown endpoints
	for _, p := range []string{"/api/v1/zit/info", "/api/v1/zit/summary", "/api/v1/nothing", "/api/v1"} {
		code, www, body := e.apiReq("GET", p, "")
		if code != http.StatusUnauthorized || !strings.HasPrefix(www, "Bearer") || v1Code(t, body) != "unauthorized" {
			t.Fatalf("%s without a token: %d %q", p, code, www)
		}
	}
	// a session cookie does not open the admin API
	if code, _ := admin.get("/api/v1/zit/info"); code != http.StatusUnauthorized {
		t.Fatalf("session cookie on /api/v1: %d", code)
	}

	code, _, body := e.apiReq("GET", "/api/v1/zit/info", tok)
	var info v1InfoResp
	if code != http.StatusOK || json.Unmarshal([]byte(body), &info) != nil {
		t.Fatalf("info: %d %s", code, body)
	}
	id, _ := e.st.InstanceID(ctx)
	if info.Product != "passzit" || info.APIVersion != 1 || info.InstanceID != id || len(id) != 36 || info.Token.Name != "FullZit" ||
		len(info.Token.Scopes) != 1 || info.Token.Scopes[0] != "read" || info.Token.ExpiresAt.Before(e.clock.Add(89*24*time.Hour)) {
		t.Fatalf("info: %+v", info)
	}
	// the identity stays
	if _, _, again := e.apiReq("GET", "/api/v1/zit/info", tok); !strings.Contains(again, id) {
		t.Fatal("instance id changed")
	}

	// summary: counts only
	admin.form("/users/invite", url.Values{"email": {"new@example.com"}, "role": {"user"}})
	code, _, body = e.apiReq("GET", "/api/v1/zit/summary", tok)
	var sum v1SummaryResp
	if code != http.StatusOK || json.Unmarshal([]byte(body), &sum) != nil {
		t.Fatalf("summary: %d %s", code, body)
	}
	if sum.Users.Total != 1 || sum.Users.Without2FA != 0 || sum.Users.PendingInvites != 1 || sum.Users.Admins != 1 || sum.Backup.Status != "never" || !sum.OK {
		t.Fatalf("summary: %+v", sum)
	}
	if strings.Contains(body, "@") {
		t.Fatalf("summary leaks an address: %s", body)
	}

	// unknown endpoint and other methods, in the v1 error format
	if code, _, body := e.apiReq("GET", "/api/v1/users", tok); code != http.StatusNotFound || v1Code(t, body) != "not_found" {
		t.Fatalf("unknown endpoint: %d", code)
	}
	if code, _, body := e.apiReq("POST", "/api/v1/zit/info", tok); code != http.StatusMethodNotAllowed || v1Code(t, body) != "method_not_allowed" {
		t.Fatalf("POST: %d", code)
	}
	// a path that leaves /api/v1/ does not reach the vault API
	if code, _, _ := e.apiReq("GET", "/api/v1/../account", tok); code == http.StatusOK {
		t.Fatal("dot-dot path reached another route")
	}

	// wrong address, revoked, expired, demoted owner
	e.ip = "192.168.7.7"
	if code, www, body := e.apiReq("GET", "/api/v1/zit/info", tok); code != http.StatusUnauthorized || v1Code(t, body) != "invalid_token" || !strings.Contains(www, "invalid_token") {
		t.Fatalf("other address: %d %q", code, www)
	}
	if l, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "admin_token.denied", Limit: 5}); len(l) == 0 {
		t.Fatal("refused address not in the audit log")
	}
	e.ip = "10.1.2.3" // in the token's network
	if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", tok); code != http.StatusOK {
		t.Fatalf("allowed network: %d", code)
	}
	e.ip = "127.0.0.1"
	e.clock = e.clock.Add(91 * 24 * time.Hour)
	if code, www, body := e.apiReq("GET", "/api/v1/zit/info", tok); code != http.StatusUnauthorized || v1Code(t, body) != "expired_token" || !strings.Contains(www, `error="expired_token"`) {
		t.Fatalf("expired: %d %q", code, www)
	}
	admin.login() // the session ended meanwhile
	tok2 := makeAdminToken(t, admin, "127.0.0.1")
	var tid int64
	_ = e.st.Pool().QueryRow(ctx, `SELECT id FROM admin_tokens WHERE revoked_at IS NULL AND expires_at > $1`, e.clock).Scan(&tid)
	if code, _ := admin.form("/settings/api/"+strconv.FormatInt(tid, 10)+"/revoke", nil); code != http.StatusSeeOther {
		t.Fatalf("revoke: %d", code)
	}
	if code, _, body := e.apiReq("GET", "/api/v1/zit/info", tok2); code != http.StatusUnauthorized || v1Code(t, body) != "invalid_token" {
		t.Fatalf("revoked: %d", code)
	}
	tok3 := makeAdminToken(t, admin, "127.0.0.1")
	var owner int64
	_ = e.st.Pool().QueryRow(ctx, `SELECT created_by FROM admin_tokens ORDER BY id DESC LIMIT 1`).Scan(&owner)
	second := e.inviteUser(admin, "second@example.com", "Second-Master-Password-1")
	_ = second
	if err := e.st.UpdateUser(ctx, 2, "", store.RoleAdmin, false); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpdateUser(ctx, owner, "", store.RoleUser, false); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", tok3); code != http.StatusUnauthorized {
		t.Fatalf("token of a former administrator: %d", code)
	}
	// it does not come back with the role
	if err := e.st.UpdateUser(ctx, owner, "", store.RoleAdmin, false); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", tok3); code != http.StatusUnauthorized {
		t.Fatalf("token back with the role: %d", code)
	}
}

// The admin API token works only on /api/v1/: every other route refuses
// it, and device tokens and session cookies do not open /api/v1/.
func TestAdminTokenRouteIsolation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	tok := makeAdminToken(t, admin, "127.0.0.1")

	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`(?m)^\t(?:app|admin|api)\("(GET|POST|PUT|DELETE) ([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 100 {
		t.Fatalf("only %d guarded routes found", len(routes))
	}
	fill := strings.NewReplacer("{id}", "1", "{item}", "1", "{file}", "x", "{page}", "intro", "{user}", "1", "{group}", "1", "{action}", "approve",
		"{name}", "x", "{prefix}", "ABCDE", "{decision}", "approve", "{$}", "")
	for _, r := range routes {
		path := fill.Replace(r[2])
		code, _, _ := e.apiReq(r[1], path, tok)
		if code < 300 || code == http.StatusNotModified {
			t.Errorf("%s %s answered %d to an admin API token", r[1], path, code)
		}
	}

	// a device token (pzd_) and a session are refused on /api/v1/
	dev, _, err := e.st.StartSession(ctx, store.NewSession{UserID: 1, Stage: store.StageFull, Kind: store.KindExt, Device: "test", Life: time.Hour})
	if err != nil || !strings.HasPrefix(dev, "pzd_") {
		t.Fatal(err)
	}
	if code, _, _ := e.apiReq("GET", "/api/account", dev); code != http.StatusOK {
		t.Fatalf("device token on the vault API: %d", code)
	}
	if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", dev); code != http.StatusUnauthorized {
		t.Fatalf("device token on /api/v1: %d", code)
	}
	if code, _ := admin.get("/api/v1/zit/summary"); code != http.StatusUnauthorized {
		t.Fatalf("session on /api/v1: %d", code)
	}
}

// Wrong tokens count toward the address block, except from trusted API
// clients; sign-ins from those stay guarded.
func TestTrustedAPIClients(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()

	// only single addresses are accepted
	base := url.Values{"session_hours": {"8"}, "idle_minutes": {"30"}, "max_attempts": {"5"}, "window_minutes": {"15"}, "block_minutes": {"30"},
		"invite_days": {"7"}, "ext_days": {"30"}, "ext_idle_days": {"14"}}
	for _, bad := range []string{"192.168.50.0/24", "nonsense", "0.0.0.0"} {
		v := url.Values{}
		for k, x := range base {
			v[k] = x
		}
		v.Set("trusted_api_clients", bad)
		if code, _ := admin.form("/settings/security", v); code != http.StatusBadRequest {
			t.Fatalf("%q accepted: %d", bad, code)
		}
	}
	base.Set("trusted_api_clients", "192.168.50.8\n192.168.50.9/32")
	if code, _ := admin.form("/settings/security", base); code != http.StatusSeeOther {
		t.Fatalf("save: %d", code)
	}
	if got := e.srv.security(context.Background()).TrustedAPIClients; len(got) != 2 || got[1] != "192.168.50.9" {
		t.Fatalf("saved %v", got)
	}

	wrong := "pza_" + strings.Repeat("A", 43)
	// an untrusted address is blocked after the failed attempts
	e.ip = "192.168.50.7"
	for i := range 5 {
		if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", wrong); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, code)
		}
	}
	if code, _, body := e.apiReq("GET", "/api/v1/zit/info", wrong); code != http.StatusTooManyRequests || v1Code(t, body) != "blocked" {
		t.Fatalf("untrusted address not blocked: %d", code)
	}
	// a device token counts as a wrong token here too
	e.ip = "192.168.50.6"
	if code, _, body := e.apiReq("GET", "/api/v1/zit/info", "pzd_x"); code != http.StatusUnauthorized || v1Code(t, body) != "invalid_token" {
		t.Fatalf("device token: %d", code)
	}

	// a trusted address gets 401, never a block, then a rate limit
	e.ip = "192.168.50.8"
	for i := range adminAPITrustedFails {
		code, www, _ := e.apiReq("GET", "/api/v1/zit/info", wrong)
		if code != http.StatusUnauthorized || !strings.Contains(www, "invalid_token") {
			t.Fatalf("trusted attempt %d: %d", i, code)
		}
	}
	if code, _, body := e.apiReq("GET", "/api/v1/zit/info", wrong); code != http.StatusTooManyRequests || v1Code(t, body) != "rate_limited" {
		t.Fatalf("trusted address not rate limited: %d", code)
	}
	if until, _ := e.st.BlockedUntil(context.Background(), "192.168.50.8"); !until.IsZero() {
		t.Fatal("trusted address blocked")
	}
	e.clock = e.clock.Add(2 * time.Minute)
	if code, _, _ := e.apiReq("GET", "/api/v1/zit/info", wrong); code != http.StatusUnauthorized {
		t.Fatalf("rate limit did not end: %d", code)
	}
	// sign-ins from the trusted address are still blocked after failures
	c := e.client()
	for range 5 {
		c.do("POST", "/api/login", map[string]string{"email": "admin@example.com", "auth": b64(make([]byte, 32))}, nil)
	}
	if code, _ := c.do("POST", "/api/login", map[string]string{"email": "admin@example.com", "auth": b64(make([]byte, 32))}, nil); code != http.StatusTooManyRequests {
		t.Fatalf("sign-in from a trusted API client not guarded: %d", code)
	}
}

// A policy change is recorded with its time when it is saved, after the
// settings before it.
func TestKDFPolicyHistory(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin()
	if err := e.st.NoteKDFPolicy(ctx, fastKDF); err != nil {
		t.Fatal(err)
	}
	next := fastKDF
	next.T++
	if err := e.st.NoteKDFPolicy(ctx, next); err != nil {
		t.Fatal(err)
	}
	if err := e.st.NoteKDFPolicy(ctx, next); err != nil { // no second entry
		t.Fatal(err)
	}
	var h struct {
		Policy vaultcrypto.KDF `json:"policy"`
		Epochs []struct {
			KDF   vaultcrypto.KDF `json:"kdf"`
			Since time.Time       `json:"since"`
		} `json:"epochs"`
	}
	if err := e.st.GetSetting(ctx, "kdf_history", &h); err != nil {
		t.Fatal(err)
	}
	last := h.Epochs[len(h.Epochs)-1]
	if h.Policy != next || len(h.Epochs) != 2 || !h.Epochs[0].Since.IsZero() || last.KDF != next || last.Since.IsZero() {
		t.Fatalf("history %+v", h)
	}
	// a sign-in page that read the old policy (or a fallback) never writes
	if _, _, err := e.st.Prelogin(ctx, "nobody@example.org", fastKDF); err != nil {
		t.Fatal(err)
	}
	var h2 struct {
		Epochs []json.RawMessage `json:"epochs"`
	}
	if err := e.st.GetSetting(ctx, "kdf_history", &h2); err != nil || len(h2.Epochs) != 2 {
		t.Fatalf("prelogin changed the history: %d %v", len(h2.Epochs), err)
	}
}

// An unknown address that moves to the new settings gets a new salt, as
// an account does when its client re-keys; one that stays keeps its salt.
func TestPreloginFakeSaltMoves(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin()
	strong := vaultcrypto.KDF{Alg: "argon2id", M: 128 * 1024, T: 3, P: 4}
	if err := e.st.NoteKDFPolicy(ctx, fastKDF); err != nil {
		t.Fatal(err)
	}
	type answer struct {
		k    vaultcrypto.KDF
		salt string
	}
	before := map[string]answer{}
	for i := range 200 {
		a := "ghost" + strconv.Itoa(i) + "@example.org"
		k, salt, err := e.st.Prelogin(ctx, a, fastKDF)
		if err != nil {
			t.Fatal(err)
		}
		before[a] = answer{k, salt}
	}
	if err := e.st.NoteKDFPolicy(ctx, strong); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(90 * 24 * time.Hour)
	moved, stayed := 0, 0
	for a, b := range before {
		k, salt, err := e.st.Prelogin(ctx, a, strong)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case k == b.k && salt == b.salt:
			stayed++
		case k == strong && salt != b.salt:
			moved++
		default:
			t.Fatalf("%s: %+v %q → %+v %q", a, b.k, b.salt, k, salt)
		}
		if k2, salt2, _ := e.st.Prelogin(ctx, a, strong); k2 != k || salt2 != salt {
			t.Fatal("answer not stable")
		}
	}
	if moved == 0 || stayed == 0 {
		t.Fatalf("moved %d, stayed %d", moved, stayed)
	}
}

// Admin API tokens end when their administrator's account may have been
// in other hands: 2FA reset, new master password, recovery.
func TestAdminTokensRevokedOnAccountReset(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin()
	mk := func() int64 {
		_, tk, err := e.st.CreateAdminToken(ctx, store.AdminToken{Name: "FullZit", Scopes: []string{"read"}, AllowedIPs: []string{"10.1.1.1"}, CreatedBy: 1, ExpiresAt: e.clock.Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		return tk.ID
	}
	open := func() int {
		list, err := e.st.AdminTokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, tk := range list {
			if tk.RevokedAt == nil {
				n++
			}
		}
		return n
	}
	mk()
	mk()
	if err := e.st.ResetTwoFactor(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if n := open(); n != 0 {
		t.Fatalf("2FA reset left %d tokens", n)
	}
	mk()
	if n, err := e.st.RevokeAdminTokensOf(ctx, 1); err != nil || n != 1 || open() != 0 {
		t.Fatalf("revoke of: %d %v", n, err)
	}
}

// A token answers only on endpoints its scope covers.
func TestAdminAPIScope(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.setupAdmin()
	tok, _, err := e.st.CreateAdminToken(ctx, store.AdminToken{Name: "later", Scopes: []string{"users.write"}, AllowedIPs: []string{"127.0.0.1"}, CreatedBy: 1, ExpiresAt: e.clock.Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	if code, _, body := e.apiReq("GET", "/api/v1/zit/info", tok); code != http.StatusForbidden || v1Code(t, body) != "insufficient_scope" {
		t.Fatalf("other scope: %d %s", code, body)
	}
}
