package vaultcrypto

import (
	"encoding/json"
	"os"
	"testing"
)

// The vectors FullZit tests against too: what a service user opens.
func TestServiceVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/service-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]string
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	priv, _ := B64.DecodeString(v["private_key_pkcs8"])
	pub, _ := B64.DecodeString(v["public_key"])
	if Fingerprint(pub) != v["fingerprint"] {
		t.Fatal("fingerprint")
	}
	key, err := OpenSealed(priv, v["wrapped_key"], AADVaultKey(v["vault_id"]))
	if err != nil || B64.EncodeToString(key) != v["vault_key"] {
		t.Fatalf("vault key: %v", err)
	}
	for _, x := range [][3]string{{"name", AADVaultName(v["vault_id"]), "name_plain"}, {"item_data", AADItem(v["vault_id"], v["item_id"]), "item_plain"}, {"folder_data", AADItem(v["vault_id"], v["folder_id"]), "folder_plain"}} {
		p, err := Open(key, v[x[0]], x[1])
		if err != nil || string(p) != v[x[2]] {
			t.Fatalf("%s: %v", x[0], err)
		}
	}
	if _, err := Open(key, v["item_data"], AADItem(v["vault_id"], v["folder_id"])); err == nil {
		t.Fatal("an item opened under another id")
	}
}
