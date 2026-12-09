package helper

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// resetSchema empties the public schema before a rollback restores the
// database backup into it. The owner of the database (PostgreSQL 15 and
// newer, as install.sh and the appliance set it up) drops and recreates
// the schema; otherwise the console user's own tables, views and sequences
// in it are dropped.
func resetSchema(ctx context.Context, dbURL string) error {
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	tx, err := c.Begin(ctx)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, "DROP SCHEMA public CASCADE; CREATE SCHEMA public"); err == nil {
		return tx.Commit(ctx)
	}
	_ = tx.Rollback(ctx)

	tx, err = c.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT format('DROP %s IF EXISTS %I.%I CASCADE',
			CASE c.relkind WHEN 'v' THEN 'VIEW' WHEN 'm' THEN 'MATERIALIZED VIEW' WHEN 'S' THEN 'SEQUENCE' ELSE 'TABLE' END,
			n.nspname, c.relname)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'v', 'm', 'S')
			AND c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
		ORDER BY c.relkind = 'S', c.relname`)
	if err != nil {
		return err
	}
	stmts, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, s := range stmts {
		if _, err := tx.Exec(ctx, s); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
