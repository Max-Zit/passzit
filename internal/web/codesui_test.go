package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/max-zit/passzit/internal/webauthn"
	"github.com/max-zit/passzit/internal/webauthn/webauthntest"
)

// TestCodesInBrowser uses one-time codes where people look for them: the
// button of a row, the editor (a typed key, a QR picture, other settings),
// the QR code for another phone, and the authenticator apps of the account.
func TestCodesInBrowser(t *testing.T) {
	br, e, admin, put := browserVault(t)
	pv := admin.personal()
	team, _ := admin.newShared("Team")
	admin.sync(0)
	totp := func(d map[string]any, key string) map[string]any { d["login"].(map[string]any)["totp"] = key; return d }
	const web, two = "otpauth://totp/BackupZit:admin?secret=JBSWY3DPEHPK3PXP&issuer=BackupZit", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	put(pv, totp(newLogin("Web code", "admin", "Pw-1", nil, "https://192.168.100.11:8443/"), web))
	put(pv, newLogin("No code", "u", "Pw-2", nil, "https://none.example"))
	all := totp(newLogin("Everything there is on one long name of a server", "root", "Pw-3", connectTo("ssh", "10.0.0.1"), "https://10.0.0.1"), web)
	all["logins"] = []any{map[string]any{"id": "s1", "username": "two", "password": "Pw-4", "urls": []string{}, "totp": two, "connect": connectTo("rdp", "10.0.0.1")}}
	put(pv, all)
	creds := put(pv, totp(newLogin("Domain admin", "da", "Pw-5", nil), two))
	linked := newLogin("Linked", "", "", connectTo("rdp", "10.0.0.2"))
	linked["source"] = map[string]any{"kind": "item", "vault": pv, "item": creds, "sign": "", "name": "Domain admin"}
	put(pv, linked)
	mine := newLogin("Mine", "", "", connectTo("rdp", "10.0.0.3"))
	mine["source"] = map[string]any{"kind": "personal"}
	put(team, mine)
	put(pv, map[string]any{"type": "folder", "name": "Folder", "icon": "", "parent": ""})
	steam := put(pv, totp(newLogin("Imported Steam", "s", "Pw-7", nil), "steam://JBSWY3DPEHPK3PXP"))
	edited := put(pv, newLogin("Edited", "e", "Pw-6", nil))

	h := e.srv.Handler()
	mux := http.NewServeMux()
	mux.Handle("/", h)
	mux.HandleFunc("/drive/code", func(w http.ResponseWriter, r *http.Request) {
		if s := r.URL.Query().Get("secret"); s != "" {
			_, _ = io.WriteString(w, admin.otherCode(s))
			return
		}
		_, _ = io.WriteString(w, admin.code())
	})
	driveBrowser(t, br, mux, "codesui.js", map[string]string{"email": admin.email, "pw": admin.pw, "web": web, "two": two})

	items, _ := admin.opened(t)
	if l := items[steam]["login"].(map[string]any); l["totp"] != "steam://JBSWY3DPEHPK3PXP" || l["username"] != "changed" {
		t.Fatalf("the imported key: %v", l)
	}
	if k := items[edited]["login"].(map[string]any)["totp"]; k != "otpauth://totp/PassZit?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60" {
		t.Fatalf("the edited key: %v", k)
	}
	if apps := admin.apps(); len(apps) != 1 || apps[0].Name != "My phone" {
		t.Fatalf("apps of the account: %d", len(apps))
	}
}

// TestKeysInBrowser adds a security key with the proof of a code, uses the
// key as the proof for a further app and removes both; the key itself is
// played by webauthntest.
func TestKeysInBrowser(t *testing.T) {
	br, e, admin, _ := browserVault(t)
	key := webauthntest.New(webauthn.AlgES256)
	h := e.srv.Handler()
	mux := http.NewServeMux()
	mux.Handle("/", h)
	mux.HandleFunc("/drive/code", func(w http.ResponseWriter, r *http.Request) {
		if s := r.URL.Query().Get("secret"); s != "" {
			_, _ = io.WriteString(w, admin.otherCode(s))
			return
		}
		_, _ = io.WriteString(w, admin.code())
	})
	mux.HandleFunc("/drive/key", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var a any = key.SignIn(q.Get("rp"), q.Get("origin"), q.Get("challenge"))
		if q.Get("new") != "" {
			a = key.Register(q.Get("rp"), q.Get("origin"), q.Get("challenge"))
		}
		_ = json.NewEncoder(w).Encode(a)
	})
	driveBrowser(t, br, mux, "keysui.js", map[string]string{"host": "localhost", "email": admin.email, "pw": admin.pw})
	keys, err := e.st.SecurityKeys(context.Background(), 1)
	if apps := admin.apps(); err != nil || len(keys) != 0 || len(apps) != 2 {
		t.Fatalf("%d keys, %d apps, %v", len(keys), len(apps), err)
	}
}
