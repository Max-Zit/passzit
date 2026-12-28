package helper

import (
	"context"
	"errors"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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

// resetStatements are what empties PassZit's part of the public schema before a
// rollback restores the database backup into it. pg_restore --clean would drop
// only what the backup has: tables a failed newer version created would
// stay while schema_migrations goes back, and every later attempt would
// stop at "already exists". So the relations the console's database user
// created since the update began (not in before) go first, then PassZit's
// own tables and sequences. Tables of other programs stay; nothing is
// dropped with CASCADE, so an object of another program that depends on a
// PassZit table makes the rollback stop with an error instead of being
// removed with it.
func resetStatements(ctx context.Context, tx pgx.Tx, before map[string]bool) ([]string, error) {
	var views, tabs, seqs []string
	if before != nil {
		known := []string{}
		for n := range before {
			known = append(known, n)
		}
		rows, err := tx.Query(ctx, `SELECT c.relkind::text, c.relname::text
			FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
				AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
				AND NOT (c.relname = ANY($1))
			ORDER BY c.relname`, known)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var kind, name string
			if err := rows.Scan(&kind, &name); err != nil {
				rows.Close()
				return nil, err
			}
			q := "public." + pgx.Identifier{name}.Sanitize()
			switch kind {
			case "v":
				views = append(views, "DROP VIEW IF EXISTS "+q)
			case "m":
				views = append(views, "DROP MATERIALIZED VIEW IF EXISTS "+q)
			case "S":
				seqs = append(seqs, q)
			default:
				tabs = append(tabs, q)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	for _, t := range store.Tables() {
		tabs = append(tabs, "public."+pgx.Identifier{t}.Sanitize())
	}
	for _, s := range store.Sequences() {
		seqs = append(seqs, "public."+pgx.Identifier{s}.Sanitize())
	}
	// new and own tables in one statement, then the sequences in one: a
	// new table that an old one points to (or a new sequence an old column
	// uses) goes together with it, still without CASCADE
	stmts := append(views, "DROP TABLE IF EXISTS "+strings.Join(tabs, ", "))
	if len(seqs) > 0 {
		stmts = append(stmts, "DROP SEQUENCE IF EXISTS "+strings.Join(seqs, ", "))
	}
	return stmts, nil
}

// checkDependants tries, in a transaction that is taken back, whether
// PassZit's tables could be dropped by a rollback. A view, a foreign key or
// another object of another program that depends on them stops that; it is
// better known before the update than after it. The console may be running:
// when its tables are in use for longer, the look is left out (the rehearsal
// after the database backup finds it too).
func checkDependants(ctx context.Context, dbURL string) error {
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
	if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '500ms'`); err != nil {
		return err
	}
	stmts, err := resetStatements(ctx, tx, nil)
	if err != nil {
		return err
	}
	for _, s := range stmts {
		_, err := tx.Exec(ctx, s)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && (pe.Code == "55P03" || pe.Code == "40P01") { // lock_not_available, deadlock_detected
			return nil
		}
		if errors.As(err, &pe) && pe.Code == "2BP01" { // dependent_objects_still_exist
			return &dependantsError{strings.ReplaceAll(pe.Detail, "\n", "; ")}
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// dependantsError names what depends on PassZit's tables.
type dependantsError struct{ objects string }

func (e *dependantsError) Error() string {
	return "other objects in the database depend on PassZit's tables, so a failed update could not be taken back: " + e.objects +
		". Remove them (they can be made again after the update), then install again"
}
