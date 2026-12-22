package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// Tests of the FullZit connection (CONNECT v1) and its service users,
// after the list in section 10 of the contract.

const fzOrigin = "https://fullzit.example.com"

// fullzit is the other side: its key pair and one attempt to connect.
type fullzit struct {
	e         *env
	origin    string
	pub, priv []byte
	verifier  string
	state     string
	withKey   bool
}

func (e *env) fullzit() *fullzit {
	pub, priv, err := vaultcrypto.NewKeyPair()
	if err != nil {
		e.t.Fatal(err)
	}
	return &fullzit{e: e, origin: fzOrigin, pub: pub, priv: priv, withKey: true}
}

func (f *fullzit) redirect() string { return f.origin + "/connect/callback" }

// query starts an attempt and returns the query of the page.
func (f *fullzit) query() url.Values {
	f.verifier, f.state = b64(vaultcrypto.Random(32)), b64(vaultcrypto.Random(32))
	sum := sha256.Sum256([]byte(f.verifier))
	q := url.Values{"client": {"fullzit"}, "v": {"1"}, "name": {"Office <b>FullZit</b>"}, "redirect_uri": {f.redirect()}, "state": {f.state},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])}, "access": {"read_act"}}
	if f.withKey {
		q.Set("public_key", b64(f.pub))
	}
	return q
}

var reqRe = regexp.MustCompile(`name="req" value="([^"]+)"`)

// open shows the page to an administrator and returns the sealed request.
func (f *fullzit) open(c *client) (string, string) {
	f.e.t.Helper()
	code, page := c.get("/connect?" + f.query().Encode())
	m := reqRe.FindStringSubmatch(page)
	if code != http.StatusOK || m == nil {
		f.e.t.Fatalf("connect page: %d", code)
	}
	return strings.ReplaceAll(m[1], "&#43;", "+"), page
}

// post sends the form and returns the status, where it redirects and the page.
func (c *client) post(path string, v url.Values) (int, string, string) {
	c.e.t.Helper()
	req, _ := http.NewRequest("POST", c.e.ts.URL+path, strings.NewReader(v.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", c.e.ts.URL)
	resp, err := c.hc.Do(req)
	if err != nil {
		c.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header.Get("Location"), string(b)
}

// allow presses Allow and returns the one-time code.
func (f *fullzit) allow(c *client, vaults bool) string {
	f.e.t.Helper()
	req, _ := f.open(c)
	v := url.Values{"req": {req}, "addr": {strings.TrimPrefix(f.origin, "https://")}, "code": {c.code()}, "action": {"allow"}}
	if vaults {
		v.Set("vaults", "1")
	}
	code, loc, _ := c.post("/connect", v)
	u, err := url.Parse(loc)
	if code != http.StatusSeeOther || err != nil || !strings.HasPrefix(loc, f.redirect()+"?") || u.Query().Get("state") != f.state || u.Query().Get("code") == "" {
		f.e.t.Fatalf("allow: %d %q", code, loc)
	}
	return u.Query().Get("code")
}

func (e *env) jsonReq(method, path, tok, purpose string, body any) (int, string) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, e.ts.URL+path, bytes.NewReader(b))
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if purpose != "" {
		req.Header.Set("X-Zit-Purpose", url.PathEscape(purpose))
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (f *fullzit) exchangeBody(code string) map[string]string {
	m := map[string]string{"code": code, "code_verifier": f.verifier, "redirect_uri": f.redirect()}
	if f.withKey {
		m["public_key"] = b64(f.pub)
	}
	return m
}

func (f *fullzit) exchange(code string) connectTokenResp {
	f.e.t.Helper()
	st, body := f.e.jsonReq("POST", connectTokenAPI, "", "", f.exchangeBody(code))
	var x connectTokenResp
	if st != http.StatusOK || json.Unmarshal([]byte(body), &x) != nil || x.ReadToken == "" {
		f.e.t.Fatalf("exchange: %d", st)
	}
	return x
}

// give shares a vault with the service user like the web vault does.
func (c *client) give(vault string, key []byte, name string, version int) int64 {
	c.e.t.Helper()
	var list []store.VaultService
	c.must("GET", "/api/services", nil, &list)
	for _, s := range list {
		if s.Name == name {
			pub, _ := vaultcrypto.B64.DecodeString(s.PublicKey)
			w, _ := vaultcrypto.SealTo(pub, key, vaultcrypto.AADVaultKey(vault))
			c.must("PUT", "/api/vaults/"+vault+"/services", store.ServiceChange{ServiceID: s.ID, WrappedKey: w, PublicKey: s.PublicKey, KeyVersion: &version}, nil)
			return s.ID
		}
	}
	c.e.t.Fatalf("no service %q in %+v", name, list)
	return 0
}

func count(t *testing.T, e *env, q string, args ...any) int {
	t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

const loginItem = `{"type":"login","name":"Switch"}`

func TestConnectWholeFlow(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	f := e.fullzit()

	// offered without a token
	if code, body := e.jsonReq("GET", "/api/v1/connect", "", "", nil); code != http.StatusOK || strings.TrimSpace(body) != `{"version":1}` {
		t.Fatalf("offer: %d %s", code, body)
	}
	// the page names no address to approve and escapes the stranger's text
	_, page := f.open(admin)
	if strings.Contains(page, "<b>FullZit</b>") || strings.Contains(page, `connect-host`) || !strings.Contains(page, vaultcrypto.Fingerprint(f.pub)) || !strings.Contains(page, `name="addr"`) {
		t.Fatal("the page for an unknown address")
	}
	code := f.allow(admin, true)
	// nothing exists before the exchange
	if n := count(t, e, `SELECT (SELECT count(*) FROM admin_tokens)+(SELECT count(*) FROM connections)+(SELECT count(*) FROM service_users)`); n != 0 {
		t.Fatalf("%d rows before the exchange", n)
	}
	x := f.exchange(code)
	if x.Product != "passzit" || x.InstanceID == "" || x.ActionToken != nil || x.Service == nil || x.Service.Fingerprint != vaultcrypto.Fingerprint(f.pub) || !strings.HasPrefix(x.Service.ShareURL, "/connect/vaults/") {
		t.Fatalf("answer: product %q service %v", x.Product, x.Service != nil)
	}
	if d := x.ExpiresAt.Sub(e.clock).Hours() / 24; d < 364 || d > 366 {
		t.Fatalf("valid for %.0f days", d)
	}
	svc := x.Service.Token
	if code, _ := e.jsonReq("GET", "/api/v1/zit/summary", x.ReadToken, "", nil); code != http.StatusOK {
		t.Fatalf("summary: %d", code)
	}

	// a vault for it
	vid, key := admin.newShared("Network devices")
	item, trash := newUUID(), newUUID()
	for _, id := range []string{item, trash} {
		d, _ := vaultcrypto.Seal(key, []byte(loginItem), vaultcrypto.AADItem(vid, id))
		admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vid, Data: d}, nil)
	}
	admin.must("POST", "/api/items/"+trash+"/trash", nil, nil)
	if _, body := e.jsonReq("GET", "/api/v1/service/vaults", svc, "", nil); strings.TrimSpace(body) != `{"vaults":[]}` {
		t.Fatalf("vaults before sharing: %s", body)
	}
	base := "/api/v1/service/vaults/" + vid
	if code, _ := e.jsonReq("GET", base+"/items/"+item, svc, "x", nil); code != http.StatusNotFound {
		t.Fatalf("item before sharing: %d", code)
	}
	admin.give(vid, key, "FullZit fullzit.example.com", 1)
	var vs struct{ Vaults []store.ServiceVault }
	_, body := e.jsonReq("GET", "/api/v1/service/vaults", svc, "", nil)
	if json.Unmarshal([]byte(body), &vs) != nil || len(vs.Vaults) != 1 || vs.Vaults[0].KeyVersion != 1 {
		t.Fatalf("vaults: %s", body)
	}
	got, err := vaultcrypto.OpenSealed(f.priv, vs.Vaults[0].WrappedKey, vaultcrypto.AADVaultKey(vid))
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("vault key: %v", err)
	}
	if n, err := vaultcrypto.Open(got, vs.Vaults[0].Name, vaultcrypto.AADVaultName(vid)); err != nil || string(n) != "Network devices" {
		t.Fatalf("name: %q %v", n, err)
	}
	// the list: no trash, a purpose is needed, and it is in the audit log
	if code, _ := e.jsonReq("GET", base+"/items", svc, "", nil); code != http.StatusBadRequest {
		t.Fatalf("list without a purpose: %d", code)
	}
	var is struct{ Items []store.ServiceItem }
	_, body = e.jsonReq("GET", base+"/items", svc, "choose a login", nil)
	if err := json.Unmarshal([]byte(body), &is); err != nil || len(is.Items) != 1 || is.Items[0].ID != item {
		t.Fatalf("items: %v %s", err, body)
	}
	var it store.ServiceItem
	code2, body := e.jsonReq("GET", base+"/items/"+item, svc, "WatchZit ažuriranje, akcija #812", nil)
	if code2 != http.StatusOK || json.Unmarshal([]byte(body), &it) != nil {
		t.Fatalf("item: %d %s", code2, body)
	}
	if p, err := vaultcrypto.Open(got, it.Data, vaultcrypto.AADItem(vid, item)); err != nil || string(p) != loginItem {
		t.Fatalf("item content: %v", err)
	}
	if code, _ := e.jsonReq("GET", base+"/items/"+trash, svc, "x", nil); code != http.StatusNotFound {
		t.Fatalf("item in the trash: %d", code)
	}
	for _, p := range []string{strings.Repeat("x", 201), "a\nb", "a\u202eb", " "} {
		if code, _ := e.jsonReq("GET", base+"/items/"+item, svc, p, nil); code != http.StatusBadRequest {
			t.Fatalf("purpose %q: %d", p, code)
		}
	}
	if n := count(t, e, `SELECT count(*) FROM audit_log WHERE action='service.item.read' AND target='item:'||$1 AND detail LIKE '%akcija #812'`, item); n != 1 {
		t.Fatalf("%d audit entries of the read", n)
	}
	var used []store.AccessEntry
	admin.must("GET", "/api/items/"+item+"/access", nil, &used)
	if len(used) == 0 || used[0].Via != "service" || used[0].Purpose != "WatchZit ažuriranje, akcija #812" {
		t.Fatalf("who used it: %+v", used)
	}
	// the list counts as a read of every item it held
	if len(used) != 2 {
		t.Fatalf("%d uses", len(used))
	}
	// the members see it
	var m vaultMembersResp
	admin.must("GET", "/api/vaults/"+vid+"/members", nil, &m)
	if len(m.Members) != 1 || len(m.Services) != 1 {
		t.Fatalf("members: %+v", m)
	}

	// each token only opens its own doors, and none of them writes
	for _, c := range []struct {
		method, path, tok string
		want              int
	}{
		{"GET", "/api/v1/zit/summary", svc, 403}, {"DELETE", "/api/v1/connect", svc, 403}, {"GET", "/api/v1/service/vaults", x.ReadToken, 403},
		{"GET", base + "/items", x.ReadToken, 403}, {"POST", base + "/items", svc, 405}, {"PUT", base + "/items/" + item, svc, 405}, {"DELETE", base, svc, 405},
		{"GET", base, svc, 404}, {"GET", "/api/v1/service/users", svc, 404}, {"GET", base + "/items/" + item + "/x", svc, 404}, {"GET", "/api/v1/nothing", svc, 404},
		{"GET", "/api/v1/service/vaults", "", 401}, {"GET", "/api/sync", svc, 401}, {"GET", "/api/account", x.ReadToken, 401}, {"PUT", "/api/v1/connect", x.ReadToken, 405}, {"GET", connectTokenAPI, "", 405},
	} {
		if code, _ := e.jsonReq(c.method, c.path, c.tok, "x", nil); code != c.want {
			t.Errorf("%s %s: %d, want %d", c.method, c.path, code, c.want)
		}
	}
	var info v1InfoResp
	_, body = e.jsonReq("GET", "/api/v1/zit/info", svc, "", nil)
	if json.Unmarshal([]byte(body), &info) != nil || info.Token.Kind != "service" || info.Token.Name != "FullZit fullzit.example.com" {
		t.Fatalf("info: %s", body)
	}

	// no secret in the audit log or in plain form in the database
	for _, s := range []string{code, f.verifier, x.ReadToken, svc} {
		if n := count(t, e, `SELECT (SELECT count(*) FROM audit_log WHERE detail LIKE '%'||$1||'%' OR target LIKE '%'||$1||'%') + (SELECT count(*) FROM connect_codes WHERE code_hash=$1)
			+ (SELECT count(*) FROM admin_tokens WHERE token_hash=$1) + (SELECT count(*) FROM service_users WHERE token_hash=$1)`, s); n != 0 {
			t.Fatal("a secret is stored in plain form")
		}
	}

	// from another address nothing works
	e.ip = "10.9.9.9"
	for _, tok := range []string{x.ReadToken, svc} {
		if code, _ := e.jsonReq("GET", "/api/v1/zit/info", tok, "", nil); code != http.StatusUnauthorized {
			t.Fatalf("from another address: %d", code)
		}
	}
	e.ip = "127.0.0.1"

	// the settings page shows it and ends it: the vault needs a new key
	_, page = admin.get("/settings/fullzit")
	if !strings.Contains(page, "fullzit.example.com") || !strings.Contains(page, vaultcrypto.Fingerprint(f.pub)) || strings.Contains(page, x.ReadToken) {
		t.Fatal("settings page")
	}
	if code, _ := admin.form("/settings/fullzit/1/end", nil); code != http.StatusSeeOther {
		t.Fatalf("end: %d", code)
	}
	for _, tok := range []string{x.ReadToken, svc} {
		if code, _ := e.jsonReq("GET", "/api/v1/zit/info", tok, "", nil); code != http.StatusUnauthorized {
			t.Fatalf("after the end: %d", code)
		}
	}
	if n := count(t, e, `SELECT count(*) FROM vaults WHERE needs_rotation AND id=$1`, vid); n != 1 {
		t.Fatal("the vault is not marked for a new key")
	}
}

// The page: who may see it, what it refuses, and what it never does.
func TestConnectPage(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	f := e.fullzit()

	// signed out: a fixed page that opens the address again, then the sign-in
	q := f.query()
	out := e.client()
	code, page := out.get("/connect?" + q.Encode())
	if code != http.StatusOK || !strings.Contains(page, `http-equiv="refresh"`) || strings.Contains(page, "Office") && !strings.Contains(page, "%3Cb%3E") {
		t.Fatalf("first page: %d", code)
	}
	resp := out.rawGet("/connect?" + q.Encode() + "&b=1")
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/login?next=%2Fconnect") {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, loc)
	}
	if code, _ := bob.get("/connect?" + q.Encode()); code != http.StatusForbidden {
		t.Fatalf("a user: %d", code)
	}
	resp = admin.rawGet("/connect?" + q.Encode())
	if c := resp.Header.Get("Content-Security-Policy"); !strings.Contains(c, "form-action 'self' https://fullzit.example.com;") || !strings.Contains(c, "frame-ancestors 'none'") {
		t.Fatalf("CSP %q", c)
	}
	if c := admin.rawGet("/settings/fullzit").Header.Get("Content-Security-Policy"); !strings.Contains(c, "form-action 'self';") {
		t.Fatalf("CSP of another page %q", c)
	}

	// anything wrong is an error page, never a redirect
	for name, change := range map[string]func(url.Values){
		"client":      func(v url.Values) { v.Set("client", "other") },
		"version":     func(v url.Values) { v.Set("v", "2") },
		"access":      func(v url.Values) { v.Set("access", "all") },
		"unknown":     func(v url.Values) { v.Set("x", "1") },
		"repeated":    func(v url.Values) { v.Add("state", v.Get("state")) },
		"short state": func(v url.Values) { v.Set("state", "abc") },
		"challenge":   func(v url.Values) { v.Set("code_challenge", v.Get("code_challenge")+"A") },
		"http":        func(v url.Values) { v.Set("redirect_uri", "http://fullzit.example.com/connect/callback") },
		"path":        func(v url.Values) { v.Set("redirect_uri", fzOrigin+"/connect/callback/x") },
		"dots":        func(v url.Values) { v.Set("redirect_uri", fzOrigin+"/a/../connect/callback") },
		"encoded":     func(v url.Values) { v.Set("redirect_uri", fzOrigin+"/connect%2Fcallback") },
		"query":       func(v url.Values) { v.Set("redirect_uri", fzOrigin+"/connect/callback?x=1") },
		"fragment":    func(v url.Values) { v.Set("redirect_uri", fzOrigin+"/connect/callback#x") },
		"user info":   func(v url.Values) { v.Set("redirect_uri", "https://fullzit.example.com@evil.example/connect/callback") },
		"host chars":  func(v url.Values) { v.Set("redirect_uri", "https://a;script-src *.evil/connect/callback") },
		"backslash": func(v url.Values) {
			v.Set("redirect_uri", `https://evil.example\@fullzit.example.com/connect/callback`)
		},
		"zero key":  func(v url.Values) { v.Set("public_key", b64(make([]byte, 32))) },
		"short key": func(v url.Values) { v.Set("public_key", b64(make([]byte, 31))) },
		"empty key": func(v url.Values) { v.Set("public_key", "") },
		"IPv6":      func(v url.Values) { v.Set("redirect_uri", "https://[2001:db8::1]/connect/callback") },
	} {
		v := f.query()
		change(v)
		resp := admin.rawGet("/connect?" + v.Encode())
		if resp.StatusCode != http.StatusBadRequest || resp.Header.Get("Location") != "" {
			t.Errorf("%s: %d", name, resp.StatusCode)
		}
		if strings.Contains(resp.Header.Get("Content-Security-Policy"), "evil") {
			t.Errorf("%s: the CSP was changed", name)
		}
	}

	allow := func(change func(url.Values)) (int, string, string) {
		req, _ := f.open(admin)
		v := url.Values{"req": {req}, "addr": {"fullzit.example.com"}, "code": {admin.code()}, "action": {"allow"}}
		change(v)
		return admin.post("/connect", v)
	}
	// a wrong address, a wrong code, a changed request
	if code, loc, page := allow(func(v url.Values) { v.Set("addr", "fullzit.example.org") }); code != http.StatusBadRequest || loc != "" || strings.Contains(page, "connect-host") {
		t.Fatalf("wrong address: %d %s", code, loc)
	}
	if code, loc, _ := allow(func(v url.Values) { v.Set("code", "000000") }); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("wrong code: %d", code)
	}
	if code, loc, _ := allow(func(v url.Values) { v.Del("code") }); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("no code: %d", code)
	}
	if code, loc, _ := allow(func(v url.Values) { v.Set("req", v.Get("req")[:40]+"AAAA"+v.Get("req")[44:]) }); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("changed request: %d", code)
	}
	// the page of one administrator does not work for another, nor for long
	carol := e.inviteUser(admin, "carol@example.com", "Carol-Master-Password-2")
	if _, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET role='admin' WHERE email='carol@example.com'`); err != nil {
		t.Fatal(err)
	}
	req, _ := f.open(admin)
	if code, loc, _ := carol.post("/connect", url.Values{"req": {req}, "addr": {"fullzit.example.com"}, "code": {carol.code()}, "action": {"allow"}}); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("another administrator's page: %d", code)
	}
	req, _ = f.open(admin)
	e.clock = e.clock.Add(16 * time.Minute)
	if code, loc, _ := admin.post("/connect", url.Values{"req": {req}, "addr": {"fullzit.example.com"}, "code": {admin.code()}, "action": {"allow"}}); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("an old page: %d", code)
	}
	// Cancel: to an unknown address never, to a typed or known one yes
	if code, loc, _ := allow(func(v url.Values) { v.Set("action", "cancel"); v.Set("addr", "") }); code != http.StatusSeeOther || loc != "/settings/fullzit" {
		t.Fatalf("cancel unknown: %d %s", code, loc)
	}
	denied := func(code int, loc string) bool {
		return code == http.StatusSeeOther && strings.HasPrefix(loc, fzOrigin+"/connect/callback?error=access_denied&state="+f.state)
	}
	if code, loc, _ := allow(func(v url.Values) { v.Set("action", "cancel") }); !denied(code, loc) {
		t.Fatalf("cancel typed: %d %s", code, loc)
	}
	f.exchange(f.allow(admin, false))
	if code, loc, _ := allow(func(v url.Values) { v.Set("action", "cancel"); v.Set("addr", "") }); !denied(code, loc) {
		t.Fatalf("cancel known: %d %s", code, loc)
	}
	// a known address needs no typing and is named
	if _, page := f.open(admin); strings.Contains(page, `name="addr"`) || !strings.Contains(page, "connect-host") {
		t.Fatal("the page for a known address")
	}
}

// The exchange: every wrong one is the same 400.
func TestConnectExchange(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	f := e.fullzit()
	wrong := func(what string, body map[string]string) {
		t.Helper()
		st, b := e.jsonReq("POST", connectTokenAPI, "", "", body)
		if st != http.StatusBadRequest || strings.TrimSpace(b) != `{"error":{"code":"invalid_grant","message":"The code is not valid."}}` {
			t.Errorf("%s: %d %s", what, st, b)
		}
		e.clock = e.clock.Add(time.Second)
	}
	code := f.allow(admin, true)
	with := func(k, v string) map[string]string { m := f.exchangeBody(code); m[k] = v; return m }
	wrong("verifier", with("code_verifier", b64(vaultcrypto.Random(32))))
	wrong("redirect", with("redirect_uri", "https://evil.example/connect/callback"))
	wrong("key", with("public_key", b64(vaultcrypto.Random(32))))
	wrong("no key", with("public_key", ""))
	wrong("code", with("code", "nothing"))
	x := f.exchange(code) // wrong tries did not use it up
	// twice within its life: the connection it made ends
	wrong("twice", f.exchangeBody(code))
	if st, _ := e.jsonReq("GET", "/api/v1/zit/info", x.ReadToken, "", nil); st != http.StatusUnauthorized {
		t.Fatalf("the token of a code used twice: %d", st)
	}
	wrong("three times", f.exchangeBody(code))
	// late: only refused
	code = f.allow(admin, true)
	x = f.exchange(code)
	e.clock = e.clock.Add(3 * time.Minute)
	wrong("late replay", f.exchangeBody(code))
	if st, _ := e.jsonReq("GET", "/api/v1/zit/info", x.ReadToken, "", nil); st != http.StatusOK {
		t.Fatalf("a late replay ended the connection: %d", st)
	}
	code = f.allow(admin, true)
	e.clock = e.clock.Add(2*time.Minute + time.Second)
	wrong("late", f.exchangeBody(code))
	// the same key under another address (the page says which one it has),
	// or the key of a person; and at the exchange, when it was taken since
	g := e.fullzit()
	own := g.pub
	g.origin, g.pub = "https://other.example.com:8443", f.pub
	if st, page := admin.get("/connect?" + g.query().Encode()); st != http.StatusConflict || !strings.Contains(page, "fullzit.example.com") || strings.Contains(page, `value="allow"`) {
		t.Fatalf("a key of another connection: %d", st)
	}
	g.pub = admin.keys.public
	if st, page := admin.get("/connect?" + g.query().Encode()); st != http.StatusBadRequest || strings.Contains(page, `value="allow"`) {
		t.Fatalf("a person's key: %d", st)
	}
	g.pub = own
	code = g.allow(admin, true)
	if _, err := e.st.Pool().Exec(ctx, `UPDATE service_users SET public_key=$1`, b64(own)); err != nil {
		t.Fatal(err)
	}
	wrong("a key taken since", g.exchangeBody(code))
	if _, err := e.st.Pool().Exec(ctx, `UPDATE service_users SET public_key=$1`, b64(f.pub)); err != nil {
		t.Fatal(err)
	}
	// ended between Allow and the exchange
	e.clock = e.clock.Add(time.Minute)
	code = f.allow(admin, true)
	if code, _ := admin.form("/settings/fullzit/"+strconv.Itoa(count(t, e, `SELECT id::int FROM connections`))+"/end", nil); code != http.StatusSeeOther {
		t.Fatalf("end: %d", code)
	}
	wrong("ended meanwhile", f.exchangeBody(code))
	x = f.exchange(f.allow(admin, true))
	if n := count(t, e, `SELECT count(*) FROM connections`); n != 1 {
		t.Fatalf("%d connections after refused exchanges", n)
	}

	// the approver changes between Allow and the exchange
	code = f.allow(admin, true)
	if _, err := e.st.RevokeAdminTokensOf(ctx, 1); err != nil { // as after a new master password
		t.Fatal(err)
	}
	wrong("new master password", f.exchangeBody(code))
	if st, _ := e.jsonReq("GET", "/api/v1/zit/info", x.Service.Token, "", nil); st != http.StatusUnauthorized {
		t.Fatalf("the service token after a new master password: %d", st)
	}
	e.clock = e.clock.Add(time.Minute)
	code = f.allow(admin, true)
	e.inviteUser(admin, "second@example.com", "Second-Master-Password-2")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE users SET role='admin' WHERE email='second@example.com'`); err != nil {
		t.Fatal(err)
	}
	if err := e.st.UpdateUser(ctx, 1, "", store.RoleAdmin, true); err != nil {
		t.Fatal(err)
	}
	wrong("disabled approver", f.exchangeBody(code))
}

// Ten wrong codes a minute, and never a block of the sign-in.
func TestConnectRateLimit(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	for i := range 14 {
		st, _ := e.jsonReq("POST", connectTokenAPI, "", "", map[string]string{"code": "x", "code_verifier": b64(vaultcrypto.Random(32))})
		if want := map[bool]int{true: 400, false: 429}[i < 10]; st != want {
			t.Fatalf("try %d: %d", i+1, st)
		}
	}
	if st, _ := e.jsonReq("POST", connectTokenAPI, "", "", strings.Repeat("x", 8<<10)); st != 429 {
		t.Fatalf("a large body: %d", st)
	}
	admin.login() // from the same address
	e.clock = e.clock.Add(time.Minute)
	if st, _ := e.jsonReq("POST", connectTokenAPI, "", "", strings.Repeat("x", 8<<10)); st != 400 {
		t.Fatalf("after a minute: %d", st)
	}
}

// Connecting again, and what ends the tokens and the vaults.
func TestConnectAgain(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	bob := e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-22")
	f := e.fullzit()
	x := f.exchange(f.allow(admin, true))
	vid, key := admin.newShared("Devices")
	item := newUUID()
	seal := func(k []byte) string {
		d, _ := vaultcrypto.Seal(k, []byte(loginItem), vaultcrypto.AADItem(vid, item))
		return d
	}
	admin.must("PUT", "/api/items/"+item, putItemReq{VaultID: vid, Data: seal(key)}, nil)
	admin.share(vid, key, "bob@example.com", "view")
	sid := admin.give(vid, key, "FullZit fullzit.example.com", 1)
	path := "/api/v1/service/vaults/" + vid + "/items/" + item
	read := func(tok string) int { st, _ := e.jsonReq("GET", path, tok, "test", nil); return st }
	if read(x.Service.Token) != 200 {
		t.Fatal("first read")
	}

	// again with the same key: the same records, the vault stays, old secrets end
	y := f.exchange(f.allow(admin, true))
	if read(y.Service.Token) != 200 || read(x.Service.Token) != 401 {
		t.Fatal("after connecting again")
	}
	if n := count(t, e, `SELECT count(*) FROM admin_tokens WHERE id=1 AND revoked_at IS NULL`); n != 1 || count(t, e, `SELECT count(*) FROM admin_tokens`) != 1 {
		t.Fatal("the token record is not the same")
	}
	// revoked by hand: both stop, and connecting again brings the vault back
	if _, err := e.st.RevokeAdminToken(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if read(y.Service.Token) != 401 {
		t.Fatal("the service token outlives its read token")
	}
	if _, page := admin.get("/settings/fullzit"); !strings.Contains(page, "Connect again") {
		t.Fatal("the settings page does not say it")
	}
	if _, err := e.st.DeleteAdminToken(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if read(y.Service.Token) != 401 {
		t.Fatal("the service token works without a read token")
	}
	y = f.exchange(f.allow(admin, true))
	if read(y.Service.Token) != 200 {
		t.Fatal("after a removed token")
	}
	if n := count(t, e, `SELECT count(*) FROM vaults WHERE needs_rotation`); n != 0 {
		t.Fatal("a renewal asked for a new key")
	}

	// sharing: only managers, only with the current key and version
	var list []store.VaultService
	bob.must("GET", "/api/services", nil, &list)
	if len(list) != 0 {
		t.Fatal("a user without a vault to manage sees the services")
	}
	pub := b64(f.pub)
	w, _ := vaultcrypto.SealTo(f.pub, key, vaultcrypto.AADVaultKey(vid))
	one, two := 1, 2
	past := e.clock.Add(-time.Hour)
	for what, c := range map[string]store.ServiceChange{
		"another key":   {ServiceID: sid, WrappedKey: w, PublicKey: b64(admin.keys.public), KeyVersion: &one},
		"old version":   {ServiceID: sid, WrappedKey: w, PublicKey: pub, KeyVersion: &two},
		"no version":    {ServiceID: sid, WrappedKey: w, PublicKey: pub},
		"unknown":       {ServiceID: 99, WrappedKey: w, PublicKey: pub, KeyVersion: &one},
		"bad key":       {ServiceID: sid, WrappedKey: "AAAA", PublicKey: pub, KeyVersion: &one},
		"end in a past": {ServiceID: sid, ExpiresAt: &past},
	} {
		if code, _ := admin.do("PUT", "/api/vaults/"+vid+"/services", c, nil); code < 400 {
			t.Errorf("%s: %d", what, code)
		}
	}
	good := store.ServiceChange{ServiceID: sid, WrappedKey: w, PublicKey: pub, KeyVersion: &one}
	if code, _ := bob.do("PUT", "/api/vaults/"+vid+"/services", good, nil); code != http.StatusForbidden {
		t.Fatalf("a member who only reads: %d", code)
	}
	if code, _ := bob.do("DELETE", "/api/vaults/"+vid+"/services/1", nil, nil); code != http.StatusForbidden {
		t.Fatalf("a member who only reads removes: %d", code)
	}
	if code, _ := admin.do("PUT", "/api/vaults/"+admin.personal()+"/services", good, nil); code != http.StatusForbidden {
		t.Fatalf("a personal vault: %d", code)
	}

	// a new vault key must be sealed to the service, too
	key2 := vaultcrypto.Random(32)
	mk := func(pub []byte) string {
		s, _ := vaultcrypto.SealTo(pub, key2, vaultcrypto.AADVaultKey(vid))
		return s
	}
	name, _ := vaultcrypto.Seal(key2, []byte("Devices"), vaultcrypto.AADVaultName(vid))
	bid, bpub := admin.directoryKey("bob@example.com")
	rot := store.Rotation{KeyVersion: 1, Data: name, Members: map[int64]string{1: mk(admin.keys.public), bid: mk(bpub)},
		Items: []store.RotatedItem{{ID: item, Data: seal(key2), Revision: admin.revisions()[item]}}}
	if code, _ := admin.do("POST", "/api/vaults/"+vid+"/rotate", rot, nil); code != http.StatusConflict {
		t.Fatalf("a rotation that forgets the service: %d", code)
	}
	rot.Services = map[int64]string{sid: mk(f.pub)}
	admin.must("POST", "/api/vaults/"+vid+"/rotate", rot, nil)
	vs, err := e.st.ServiceVaults(ctx, sid)
	if err != nil || len(vs) != 1 || vs[0].KeyVersion != 2 {
		t.Fatalf("after the rotation: %+v %v", vs, err)
	}
	if k, err := vaultcrypto.OpenSealed(f.priv, vs[0].WrappedKey, vaultcrypto.AADVaultKey(vid)); err != nil || !bytes.Equal(k, key2) {
		t.Fatal("the service has not the new key")
	}

	// an end date ends the access by itself
	end := e.clock.Add(time.Hour)
	admin.must("PUT", "/api/vaults/"+vid+"/services", store.ServiceChange{ServiceID: sid, ExpiresAt: &end}, nil)
	if read(y.Service.Token) != 200 {
		t.Fatal("before the end")
	}
	e.clock = e.clock.Add(61 * time.Minute)
	if read(y.Service.Token) != 404 {
		t.Fatal("after the end of the access")
	}
	if code, _ := admin.do("PUT", "/api/vaults/"+vid+"/services", store.ServiceChange{ServiceID: sid}, nil); code == 200 {
		t.Fatal("ended access came back without the key")
	}
	if n, err := e.st.ExpireMemberships(ctx); err != nil || n != 1 || count(t, e, `SELECT count(*) FROM vaults WHERE needs_rotation`) != 1 {
		t.Fatalf("expiry: %d %v", n, err)
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE vaults SET needs_rotation=false`); err != nil {
		t.Fatal(err)
	}

	// without the check mark, or with another key, it loses its vaults
	admin.login()
	admin.give(vid, key2, "FullZit fullzit.example.com", 2)
	if _, page := f.open(admin); !strings.Contains(page, "with 1 vault(s)") {
		t.Fatal("the page does not warn")
	}
	z := f.exchange(f.allow(admin, false))
	if z.Service != nil || read(y.Service.Token) != 401 || count(t, e, `SELECT count(*) FROM vaults WHERE needs_rotation`) != 1 || count(t, e, `SELECT count(*) FROM service_users`) != 0 {
		t.Fatal("a renewal without vaults")
	}
	z = f.exchange(f.allow(admin, true))
	admin.give(vid, key2, "FullZit fullzit.example.com", 2)
	old := z.Service.Token
	f.pub, f.priv, _ = vaultcrypto.NewKeyPair()
	z = f.exchange(f.allow(admin, true))
	if read(old) != 401 || read(z.Service.Token) != 404 {
		t.Fatal("another key kept the vaults")
	}

	// FullZit ends it; a token made by hand cannot
	hand := makeAdminToken(t, admin, "127.0.0.1")
	if st, _ := e.jsonReq("DELETE", "/api/v1/connect", hand, "", nil); st != http.StatusForbidden {
		t.Fatalf("a token made by hand: %d", st)
	}
	if st, _ := e.jsonReq("DELETE", "/api/v1/connect", z.ReadToken, "", nil); st != http.StatusNoContent {
		t.Fatalf("end: %d", st)
	}
	if st, _ := e.jsonReq("GET", "/api/v1/zit/info", z.ReadToken, "", nil); st != http.StatusUnauthorized {
		t.Fatalf("after the end: %d", st)
	}
	if st, _ := e.jsonReq("GET", "/api/v1/zit/info", hand, "", nil); st != http.StatusOK {
		t.Fatalf("the token made by hand: %d", st)
	}
}

// Without the test mode, an administrator without a second factor cannot
// allow anything (the code is asked for on the server, not only the page).
func TestConnectNeedsSecondFactor(t *testing.T) {
	e := newEnv(t)
	admin := e.setupAdmin()
	if _, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET totp_enabled=false`); err != nil {
		t.Fatal(err)
	}
	f := e.fullzit()
	req, page := f.open(admin)
	if strings.Contains(page, `value="allow"`) {
		t.Fatal("Allow without a second factor")
	}
	v := url.Values{"req": {req}, "addr": {"fullzit.example.com"}, "action": {"allow"}}
	if code, loc, _ := admin.post("/connect", v); code != http.StatusBadRequest || loc != "" {
		t.Fatalf("allowed without a second factor: %d", code)
	}
	e.srv.DevNo2FA = true
	if code, _, _ := admin.post("/connect", v); code != http.StatusSeeOther {
		t.Fatalf("test mode: %d", code)
	}
}

func TestTypedOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"fullzit.example.com": fzOrigin, " https://FullZit.Example.com/ ": fzOrigin, "fullzit.example.com:443": fzOrigin,
		"fullzit.example.com:8443": fzOrigin + ":8443", "http://fullzit.example.com": "", "fullzit.example.com/x": "", "a@fullzit.example.com": "",
		"": "", "https://": "", "čokolada.example": "https://xn--okolada-i6a.example", "192.0.2.7:8443": "https://192.0.2.7:8443", "[2001:DB8::1]": "https://[2001:db8::1]", "fullzit.example.com:": "",
	} {
		if got := typedOrigin(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
