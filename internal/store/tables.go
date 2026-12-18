package store

import (
	"context"
	"io/fs"
	"regexp"
	"slices"
	"sort"

	"github.com/jackc/pgx/v5"
)

// PassZit may share its database with other programs: a restore or a
// rollback drops and dumps only PassZit's own tables and sequences, never
// everything in the public schema. Which ones are PassZit's comes from the
// embedded migrations, so a new migration needs no list to be kept.

var (
	createTableRe = regexp.MustCompile(`(?i)\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)`)
	createSeqRe   = regexp.MustCompile(`(?i)\bCREATE\s+SEQUENCE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:public\.)?([a-z_][a-z0-9_]*)`)
)

// Tables lists PassZit's tables in the public schema (those any migration
// of this program creates, and schema_migrations), sorted.
func Tables() []string {
	return migrationNames(createTableRe, "schema_migrations")
}

// Sequences lists PassZit's sequences of their own (not those of a serial
// column, which belong to their table), sorted.
func Sequences() []string {
	return migrationNames(createSeqRe)
}

func migrationNames(re *regexp.Regexp, extra ...string) []string {
	set := map[string]bool{}
	for _, n := range extra {
		set[n] = true
	}
	names, _ := fs.Glob(migrations, "migrations/*.sql")
	for _, n := range names {
		b, err := migrations.ReadFile(n)
		if err != nil {
			continue
		}
		for _, m := range re.FindAllSubmatch(b, -1) {
			set[string(m[1])] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// ownSequences lists the sequences in public that are PassZit's: its own
// sequences and those owned by a column of one of its tables.
func ownSequences(ctx context.Context, tx pgx.Tx) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT s.relname FROM pg_class s
		JOIN pg_namespace n ON n.oid = s.relnamespace
		LEFT JOIN pg_depend d ON d.classid = 'pg_class'::regclass AND d.objid = s.oid
			AND d.refclassid = 'pg_class'::regclass AND d.deptype IN ('a', 'i')
		LEFT JOIN pg_class t ON t.oid = d.refobjid
		WHERE s.relkind = 'S' AND n.nspname = 'public' AND (s.relname = ANY($1) OR t.relname = ANY($2))`,
		Sequences(), Tables())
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

// isTable reports whether name is one of PassZit's tables.
func isTable(name string) bool {
	return slices.Contains(Tables(), name)
}
