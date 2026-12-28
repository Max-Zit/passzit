package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// A server with users never makes itself a new secret key.
func TestSecretKeyMissing(t *testing.T) {
	ctx := context.Background()
	dbURL := testdb.URL(t)
	st, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	dir := t.TempDir()
	first, created, err := secretKey(ctx, st, dir)
	if err != nil || !created {
		t.Fatalf("new server: %v %v", created, err)
	}
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	if _, err := c.Exec(ctx, `INSERT INTO users(email, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key) VALUES('a@example.com', 'admin', '{}', '', 'x', '', '', '')`); err != nil {
		t.Fatal(err)
	}
	if k, created, err := secretKey(ctx, st, dir); err != nil || created || !bytes.Equal(k, first) {
		t.Fatalf("the key that is there: %v %v", created, err)
	}
	p := filepath.Join(dir, store.SecretKeyFile)
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if _, _, err := secretKey(ctx, st, dir); err == nil {
		t.Fatal("a new key on a server with users")
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the refused start left a key behind")
	}
	if !strings.Contains(newKeyCommand(dir), "--env-file") || !strings.Contains(newKeyCommand(dir), dir) {
		t.Fatal(newKeyCommand(dir))
	}
	if os.Geteuid() == 0 {
		if err := newSecretKey(ctx, st, dir); err == nil {
			t.Fatal("root made a key")
		}
		return
	}
	if err := newSecretKey(ctx, st, dir); err != nil {
		t.Fatal(err)
	}
	second, _ := os.ReadFile(p)
	if err := newSecretKey(ctx, st, dir); err == nil {
		t.Fatal("a key that is there was replaced")
	}
	if b, _ := os.ReadFile(p); len(b) == 0 || !bytes.Equal(b, second) {
		t.Fatal("the key changed")
	}
}

func TestEnvFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "server.env")
	const url = "postgres://u:p$x@db/pz?sslmode=verify-full&sslrootcert=/etc/ca.pem"
	if err := os.WriteFile(p, []byte("# config\nPZ_T1="+url+"\nPZ_T2=\"file\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PZ_T1", "")
	t.Setenv("PZ_T2", "set")
	if err := loadEnvFile(p); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("PZ_T1") != url || os.Getenv("PZ_T2") != "set" {
		t.Fatalf("%q %q", os.Getenv("PZ_T1"), os.Getenv("PZ_T2"))
	}
	if loadEnvFile(p+".missing") == nil {
		t.Fatal("a missing file is no error")
	}
}
