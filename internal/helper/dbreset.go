package helper

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/store"
)

// The database may be shared with another program: the helper backs up,
// drops and restores only PassZit's own tables and sequences (store.Tables,
// store.Sequences of this version, the one an update rolls back to) and
// what the console's database user created during the failed update.

// publicRelations lists the tables, views and sequences in the public
// schema: before an update, what was there already.
func publicRelations(ctx context.Context, dbURL string) (map[string]bool, error) {
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return nil, err
	}
	defer c.Close(ctx)
	rows, err := c.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')`)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, n := range names {
		out[n] = true
	}
	return out, nil
}

// pgDumpArgs restricts pg_dump to PassZit's tables and sequences (the
// sequences of serial columns come with their tables).
func pgDumpArgs() []string {
	var args []string
	for _, n := range append(store.Tables(), store.Sequences()...) {
		args = append(args, "-t", "public."+n)
	}
	return args
}

// resetSchema empties PassZit's part of the public schema before a
// rollback restores the database backup into it. pg_restore --clean drops
// only what the backup has: tables a failed newer version created would
// stay while schema_migrations goes back, and every later attempt would
// stop at "already exists". So the relations the console's database user
// created since the update began (not in before) go first, then PassZit's
// own tables and sequences. Tables of other programs stay; nothing is
// dropped with CASCADE, so an object of another program that depends on a
// PassZit table makes the rollback stop with an error instead of being
// removed with it.
func resetSchema(ctx context.Context, dbURL string, before map[string]bool) error {
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	tx, err := c.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var stmts []string
	if before != nil {
		known := []string{}
		for n := range before {
			known = append(known, n)
		}
		rows, err := tx.Query(ctx, `SELECT format('DROP %s IF EXISTS %I.%I',
				CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
				n.nspname, c.relname)
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
				AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
				AND NOT (c.relname = ANY($1))
			ORDER BY c.relkind IN ('v', 'm') DESC, c.relkind = 'S', c.relname`, known)
		if err != nil {
			return err
		}
		if stmts, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
	}
	tables := ""
	for i, t := range store.Tables() {
		if i > 0 {
			tables += ", "
		}
		tables += "public." + pgx.Identifier{t}.Sanitize()
	}
	stmts = append(stmts, "DROP TABLE IF EXISTS "+tables)
	for _, s := range store.Sequences() {
		stmts = append(stmts, "DROP SEQUENCE IF EXISTS public."+pgx.Identifier{s}.Sanitize())
	}
	for _, s := range stmts {
		if _, err := tx.Exec(ctx, s); err != nil {
			return fmt.Errorf("%s: %w", s, err)
		}
	}
	return tx.Commit(ctx)
}
