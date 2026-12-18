package helper

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/store"
	"github.com/max-zit/passzit/internal/testdb"
)

func TestResetSchemaNewTableReferenced(t *testing.T) {
	ctx := context.Background()
	dbURL := testdb.URL(t)
	s, err := store.Open(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	before, err := publicRelations(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(ctx)
	// a newer migration: a new table that an existing table points to,
	// and a new sequence used by an existing column
	if _, err := c.Exec(ctx, `CREATE TABLE plans(id serial PRIMARY KEY); ALTER TABLE users ADD COLUMN plan_id int REFERENCES plans(id); CREATE SEQUENCE newseq; ALTER TABLE folders ADD COLUMN n bigint DEFAULT nextval('newseq')`); err != nil {
		t.Fatal(err)
	}
	if err := resetSchema(ctx, dbURL, before); err != nil {
		t.Fatalf("rollback reset fails: %v", err)
	}
}
