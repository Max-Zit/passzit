package web

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// TestConnectInBrowser connects a FullZit on another site with the real
// pages in a headless browser: signed out and signed in (the strict
// cookie), form-action after Allow, sharing a vault, a new vault key,
// connecting again, taking the vault away and the end.
func TestConnectInBrowser(t *testing.T) {
	br := browserPath()
	if br == "" {
		t.Skip("no Chromium-based browser found (set PASSZIT_BROWSER)")
	}
	if _, err := os.Stat(filepath.Join("static", "pz", "argon2.wasm")); err != nil {
		t.Skip("argon2.wasm is not built (go run ./tools/buildwasm)")
	}
	e := newEnv(t)
	admin := e.setupAdmin()
	e.inviteUser(admin, "bob@example.com", "Bob-Master-Password-1")
	e.srv.DevNo2FA = true
	vid, key := admin.newShared("Devices")
	admin.share(vid, key, "bob@example.com", "view")
	item := newUUID()
	d, _ := vaultcrypto.Seal(key, []byte(`{"type":"login","name":"Switch","login":{"username":"u","password":"secret-1","urls":[]}}`), vaultcrypto.AADItem(vid, item))
	admin.must("PUT", "/api/items/"+item, putItemReq{VaultID: vid, Data: d}, nil)

	type step struct {
		Name, Info string
		OK         bool
	}
	steps, done := make(chan step, 100), make(chan bool, 10)
	var cmu sync.RWMutex
	clock := func() time.Time {
		cmu.RLock()
		defer cmu.RUnlock()
		return e.clock
	}
	e.srv.SetClock(clock)
	e.st.SetClock(clock)
	h := e.srv.Handler()
	var pz, fz *httptest.Server
	f := e.fullzit()
	var mu sync.Mutex // guards f and got: the two servers are different goroutines
	var got connectTokenResp
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
		// the driver comes from this server, so the page's own CSP stays
		if rec.Code != http.StatusSeeOther && strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") && strings.Contains(rec.Body.String(), "<main") {
			_, _ = io.WriteString(w, `<script type="module" src="/drive.js"></script>`)
		}
	})
	mux.HandleFunc("/drive.js", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/javascript")
		http.ServeFile(w, r, filepath.Join("testdata", "connectui.js"))
	})
	mux.HandleFunc("/drive.json", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"email": admin.email, "pw": admin.pw, "fullzit": strings.TrimPrefix(f.origin, "https://"), "fingerprint": vaultcrypto.Fingerprint(f.pub)})
	})
	mux.HandleFunc("/drive/code", func(w http.ResponseWriter, _ *http.Request) {
		cmu.Lock() // a code moves the test's clock on
		defer cmu.Unlock()
		_, _ = io.WriteString(w, admin.code())
	})
	mux.HandleFunc("/drive/step", func(_ http.ResponseWriter, r *http.Request) {
		var s step
		_ = json.NewDecoder(r.Body).Decode(&s)
		steps <- s
	})
	mux.HandleFunc("/drive/done", func(http.ResponseWriter, *http.Request) { done <- true })
	mux.HandleFunc("/drive/again", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		http.Redirect(w, r, f.origin+"/", http.StatusSeeOther)
	})
	// what FullZit reads: the key version and the password
	mux.HandleFunc("/drive/read", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		var vs struct{ Vaults []store.ServiceVault }
		_, b := e.jsonReq("GET", "/api/v1/service/vaults", got.Service.Token, "", nil)
		_ = json.Unmarshal([]byte(b), &vs)
		if len(vs.Vaults) != 1 {
			_, _ = io.WriteString(w, "no vault")
			return
		}
		k, err := vaultcrypto.OpenSealed(f.priv, vs.Vaults[0].WrappedKey, vaultcrypto.AADVaultKey(vid))
		if err != nil {
			_, _ = io.WriteString(w, err.Error())
			return
		}
		var it store.ServiceItem
		_, b = e.jsonReq("GET", "/api/v1/service/vaults/"+vid+"/items/"+item, got.Service.Token, "browser test", nil)
		_ = json.Unmarshal([]byte(b), &it)
		p, err := vaultcrypto.Open(k, it.Data, vaultcrypto.AADItem(vid, item))
		if err != nil {
			_, _ = io.WriteString(w, err.Error())
			return
		}
		var x struct{ Login struct{ Password string } }
		_ = json.Unmarshal(p, &x)
		_, _ = io.WriteString(w, strconv.Itoa(vs.Vaults[0].KeyVersion)+" "+x.Login.Password)
	})
	pz = httptest.NewTLSServer(mux)
	defer pz.Close()
	// FullZit: a page that links to PassZit, and the callback
	// (a browser may load a page twice: every attempt keeps its verifier)
	verifiers := map[string]string{}
	fz = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		go_ := func(u string) {
			fmt.Fprintf(w, `<!doctype html><a id="a" href="%s">go</a><script>a.click()</script>`, u)
		}
		switch {
		case r.URL.Path == "/":
			q := f.query().Encode()
			verifiers[f.state] = f.verifier
			go_(pz.URL + "/connect?" + strings.ReplaceAll(q, "&", "&amp;"))
		case r.URL.Path == "/connect/callback" && verifiers[r.FormValue("state")] != "" && r.FormValue("code") != "":
			f.verifier = verifiers[r.FormValue("state")]
			delete(verifiers, r.FormValue("state"))
			if r.Referer() != "" {
				steps <- step{Name: "no referrer to FullZit", Info: r.Referer()}
			}
			st, b := e.jsonReq("POST", connectTokenAPI, "", "", f.exchangeBody(r.FormValue("code")))
			got = connectTokenResp{}
			if err := json.Unmarshal([]byte(b), &got); st != http.StatusOK || err != nil || got.Service == nil {
				steps <- step{Name: "exchange", Info: strconv.Itoa(st)}
				done <- true
				return
			}
			steps <- step{Name: "back in FullZit, tokens exchanged", OK: true}
			go_(pz.URL + got.Service.ShareURL)
		case r.URL.Path != "/favicon.ico":
			steps <- step{Name: "callback", Info: r.URL.Path}
			done <- true
		}
	}))
	defer fz.Close()
	u, _ := url.Parse(fz.URL)
	_, port, _ := net.SplitHostPort(u.Host)
	origin := "https://localhost:" + port // another site than 127.0.0.1
	mu.Lock()
	f.origin = origin
	mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, br, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--ignore-certificate-errors",
		"--window-size=1280,900", "--lang=en", "--user-data-dir="+browserProfile(t), origin+"/") // #nosec G204 -- the test's own browser and server
	if err := cmd.Start(); err != nil {
		t.Fatalf("browser: %v", err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	show := func(s step) {
		if s.OK {
			t.Logf("ok: %s", s.Name)
		} else {
			t.Errorf("%s: %s", s.Name, s.Info)
		}
	}
	n := 0
	for {
		select {
		case s := <-steps:
			n++
			show(s)
			continue
		case <-done:
		case <-ctx.Done():
			t.Fatal("the browser did not finish in time")
		}
		break
	}
	for len(steps) > 0 {
		n++
		show(<-steps)
	}
	if n < 17 {
		t.Errorf("only %d steps", n)
	}
	if n := count(t, e, `SELECT (SELECT count(*) FROM connections)+(SELECT count(*) FROM service_users)+(SELECT count(*) FROM service_members)`); n != 0 {
		t.Errorf("%d rows left after the end", n)
	}
	if n := count(t, e, `SELECT key_version FROM vaults WHERE id=$1`, vid); n != 3 {
		t.Errorf("key version %d", n)
	}
}
