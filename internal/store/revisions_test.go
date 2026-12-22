package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/testdb"
)

// Every revision is taken with pz_rev, which holds the lock that keeps
// syncs complete; a plain nextval would bring the gap back.
func TestRevisionsOnlyFromFunction(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(f, "_test.go") && strings.Contains(string(b), "nextval('revisions')") {
			t.Errorf("%s takes a revision without pz_rev()", f)
		}
	}
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, _ := s.db.Query(ctx, `SELECT table_name||'.'||column_name FROM information_schema.columns WHERE table_schema='public' AND column_default LIKE '%revisions%'`)
	if bad, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil || len(bad) > 0 {
		t.Fatalf("columns that take a revision without pz_rev(): %v %v", bad, err)
	}
}

// A change numbered before another one but committed after it is not lost
// for a device that syncs in between.
func TestSyncWaitsForOpenChanges(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const vid, early, late = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333"
	var uid int64
	if err := s.db.QueryRow(ctx, `INSERT INTO users(email, display_name, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key, created_at, password_changed_at)
		VALUES('a@example.com','','user','{}','s','h','w','p','w',now(),now()) RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`INSERT INTO vaults(id, kind, created_at) VALUES('` + vid + `','personal',now())`} {
		if _, err := s.db.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO vault_members(vault_id, user_id, rights, wrapped_key) VALUES($1,$2,'manage','k')`, vid, uid); err != nil {
		t.Fatal(err)
	}
	const add = `INSERT INTO items(id, vault_id, data, revision, created_at, updated_at) VALUES($1,$2,'d',pz_rev(),now(),now())`
	first, err := s.SyncData(ctx, uid, 0)
	if err != nil {
		t.Fatal(err)
	}
	has := func(x *Sync, id string) bool {
		for _, it := range x.Items {
			if it.ID == id {
				return true
			}
		}
		return false
	}
	open := func() pgx.Tx {
		tx, err := s.db.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return tx
	}
	// a long import holds the lower number while another change commits
	tx := open()
	if _, err := tx.Exec(ctx, add, early, vid); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, add, late, vid); err != nil {
		t.Fatal(err) // writers do not wait for each other
	}
	// it takes too long: the sync answers, but with the old revision
	old := syncLockWait
	syncLockWait = 200 * time.Millisecond
	defer func() { syncLockWait = old }()
	during, err := s.SyncData(ctx, uid, first.Revision)
	if err != nil {
		t.Fatal(err)
	}
	if during.Revision != first.Revision || !has(during, late) || has(during, early) {
		t.Fatalf("sync during the import: revision %d (was %d), %d items", during.Revision, first.Revision, len(during.Items))
	}
	// it ends while a sync waits: the sync has it
	syncLockWait = 10 * time.Second
	done := make(chan *Sync, 1)
	go func() {
		x, err := s.SyncData(ctx, uid, during.Revision)
		if err != nil {
			t.Error(err)
		}
		done <- x
	}()
	time.Sleep(200 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("the sync did not wait for the open change")
	default:
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	after := <-done
	if after == nil || !has(after, early) || !has(after, late) || after.Revision <= first.Revision {
		t.Fatalf("sync after the import: %+v", after)
	}
	// no lock is left behind in the pool, and lock_timeout is back
	var n int
	if err := s.db.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND database=(SELECT oid FROM pg_database WHERE datname=current_database())`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d advisory locks left (%v)", n, err)
	}
	var lt string
	if err := s.db.QueryRow(ctx, `SHOW lock_timeout`).Scan(&lt); err != nil || lt != "0" {
		t.Fatalf("lock_timeout %q (%v)", lt, err)
	}
	// a cancelled sync leaves nothing either
	tx = open()
	if _, err := tx.Exec(ctx, `SELECT pz_rev()`); err != nil {
		t.Fatal(err)
	}
	cctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	if _, err := s.SyncData(cctx, uid, 0); err == nil {
		t.Fatal("cancelled sync answered")
	}
	_ = tx.Rollback(ctx)
	if x, err := s.SyncData(ctx, uid, 0); err != nil || len(x.Items) != 2 {
		t.Fatalf("sync after a cancelled one: %v", err)
	}
}
