package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/max-zit/passzit/internal/vaultcrypto"
)

// A server may not ask for a weaker key derivation than the account had.
func TestCheckKDF(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("APPDATA", t.TempDir())
	c := &config{}
	weak, strong := vaultcrypto.KDF{Alg: "pbkdf2-sha256", T: 600_000}, vaultcrypto.DefaultKDF
	for i, x := range []struct {
		k  vaultcrypto.KDF
		ok bool
	}{{weak, true}, {strong, true}, {strong, true}, {weak, false}, {vaultcrypto.KDF{Alg: "argon2id", M: 128 * 1024, T: 3, P: 4}, true}, {strong, false}} {
		if err := c.checkKDF("https://v", "A@x.com ", x.k); (err == nil) != x.ok {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	if err := c.checkKDF("https://v", "other@x.com", weak); err != nil {
		t.Fatal("another account")
	}
	if _, err := vaultcrypto.MasterKey("x", nil, strong); err == nil {
		t.Fatal("no salt")
	}
}

// The device has a new password when the item turns out to have changed:
// the change goes into what is there now, under the vault's new key.
func TestSaveChangeAgain(t *testing.T) {
	pub, priv, _ := vaultcrypto.NewKeyPair()
	const vid, id = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	old, now := vaultcrypto.Random(32), vaultcrypto.Random(32)
	for _, other := range []string{"", "someone-elses"} {
		pw := "Old-Pass-1"
		if other != "" {
			pw = other
		}
		cur := `{"name":"Switch","notes":"new note","login":{"username":"admin","password":"` + pw + `"}}`
		saved := ""
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "PUT" {
				var q struct {
					Data       string `json:"data"`
					Revision   int64  `json:"revision"`
					KeyVersion int    `json:"key_version"`
				}
				_ = json.NewDecoder(r.Body).Decode(&q)
				if q.Revision != 7 || q.KeyVersion != 2 {
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":"stale","message":"changed"}`))
					return
				}
				b, err := vaultcrypto.Open(now, q.Data, vaultcrypto.AADItem(vid, id))
				if err != nil {
					t.Error(err)
				}
				saved = string(b)
				_, _ = w.Write([]byte(`{}`))
				return
			}
			wk, _ := vaultcrypto.SealTo(pub, now, vaultcrypto.AADVaultKey(vid))
			d, _ := vaultcrypto.Seal(now, []byte(cur), vaultcrypto.AADItem(vid, id))
			_ = json.NewEncoder(w).Encode(map[string]any{"vaults": []any{map[string]any{"id": vid, "kind": "shared", "wrapped_key": wk, "rights": "edit", "key_version": 2}},
				"items": []any{map[string]any{"id": id, "vault_id": vid, "revision": 7, "data": d}}})
		}))
		it := rawItem{ID: id, VaultID: vid, Key: old, KeyVersion: 1, Revision: 3, Rights: "edit", Data: map[string]any{"login": map[string]any{"username": "admin", "password": "Old-Pass-1"}}}
		_, err := saveChange(&config{Server: srv.URL, Token: "t", VaultsOK: []string{vaultMark(vid, now)}}, &keys{nil, priv}, it, change{old: "Old-Pass-1", apply: func(d map[string]any) {
			d["login"].(map[string]any)["password"] = "New-Pass-1"
		}, done: func(d map[string]any) bool { return rawItem{Data: d}.str("login", "password") == "New-Pass-1" }}, nil)
		srv.Close()
		if other != "" {
			if err == nil || saved != "" {
				t.Fatalf("another password was overwritten: %v", err)
			}
			continue
		}
		if err != nil || !strings.Contains(saved, "new note") || !strings.Contains(saved, "New-Pass-1") {
			t.Fatalf("%v: %s", err, saved)
		}
	}
}
