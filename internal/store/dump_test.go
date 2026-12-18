package store

import (
	"bytes"
	"context"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/testdb"
)

func TestMain(m *testing.M) { os.Exit(testdb.Main(m)) }

// Tables and Sequences, read from the migrations, are exactly what the
// migrations create.
func TestOwnTablesMatchSchema(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	rows, _ := s.db.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY 1`)
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tables, Tables()) {
		t.Fatalf("tables in the schema %v, from the migrations %v", tables, Tables())
	}
	rows, _ = s.db.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname='public' AND c.relkind='S' AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid = c.oid AND d.deptype IN ('a','i')) ORDER BY 1`)
	seqs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(seqs, Sequences()) {
		t.Fatalf("sequences in the schema %v, from the migrations %v", seqs, Sequences())
	}
}

// In a database shared with another program, a backup holds only
// PassZit's tables and a restore leaves the other program's tables and
// sequences alone.
func TestDumpRestoreSharedDatabase(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(ctx, `CREATE TABLE other_app(id serial PRIMARY KEY, v text);
		INSERT INTO other_app(v) VALUES ('kept'), ('kept too');
		CREATE SEQUENCE other_seq; SELECT setval('other_seq', 77)`); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting(ctx, "dump_test", "before"); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := s.Dump(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("other_app")) || bytes.Contains(buf.Bytes(), []byte("other_seq")) {
		t.Fatal("the backup holds another program's table")
	}
	// changes after the backup: PassZit's go back, the other program's stay
	if err := s.SetSetting(ctx, "dump_test", "after"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO other_app(v) VALUES ('new'); SELECT setval('other_seq', 99)`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if err := RestoreDump(ctx, url, bytes.NewReader(buf.Bytes())); err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	var n, seq int
	if err := c.QueryRow(ctx, `SELECT count(*) FROM other_app`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("other program's rows: %d %v", n, err)
	}
	if err := c.QueryRow(ctx, `SELECT last_value FROM other_seq`).Scan(&seq); err != nil || seq != 99 {
		t.Fatalf("other program's sequence: %d %v", seq, err)
	}
	var v string
	if err := c.QueryRow(ctx, `SELECT value #>> '{}' FROM settings WHERE key='dump_test'`).Scan(&v); err != nil || v != "before" {
		t.Fatalf("PassZit's setting after the restore: %q %v", v, err)
	}
}
