package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// After the device was changed, the save works on a server before 0.9.11
// (which refuses the unknown key_version) by saving again without it; a
// newer server's stale key answer is not retried.
func TestSaveItemOldServer(t *testing.T) {
	var bodies []map[string]any
	status := 0 // 0: behave like an old server
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		bodies = append(bodies, m)
		if status != 0 {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"stale_key","message":"The vault got a new key in the meantime. Reload and try again."}`))
			return
		}
		var q struct {
			VaultID  string `json:"vault_id"`
			Data     string `json:"data"`
			Revision int64  `json:"revision"`
		}
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if dec.Decode(&q) != nil {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"bad_request","message":"The request could not be read."}`))
			return
		}
		_, _ = w.Write([]byte(`{"revision":9}`))
	}))
	defer srv.Close()
	c := &config{Server: srv.URL, Token: "t"}
	it := rawItem{ID: "i", VaultID: "v", Revision: 3, KeyVersion: 2}
	if rev, err := saveItem(c, it, "sealed"); err != nil || rev != 9 {
		t.Fatalf("old server: revision %d, %v", rev, err)
	}
	if len(bodies) != 2 || bodies[0]["key_version"] == nil || bodies[1]["key_version"] != nil || bodies[1]["data"] != "sealed" {
		t.Fatalf("requests: %v", bodies)
	}
	bodies, status = nil, http.StatusConflict
	if _, err := saveItem(c, it, "sealed"); err == nil || len(bodies) != 1 {
		t.Fatalf("stale key retried or accepted: %v %d", err, len(bodies))
	}
}
