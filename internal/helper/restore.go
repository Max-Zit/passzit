package helper

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// restoreDB puts PassZit's part of the database back as it is in the
// backup. Dropping and restoring are one transaction: when the restore does
// not work, the database is as it was before it.
func (h *Helper) restoreDB(ctx context.Context, dbURL, path string) error {
	return h.runRestore(ctx, dbURL, path, true)
}

// rehearseRestore does the same with the tables only, without their rows,
// and takes it back at the end: does a rollback work with this server, these
// programs and this backup?
func (h *Helper) rehearseRestore(ctx context.Context, dbURL, path string) error {
	return h.runRestore(ctx, dbURL, path, false)
}

func (h *Helper) runRestore(ctx context.Context, dbURL, path string, forGood bool) error {
	env, err := pgEnv(dbURL)
	if err != nil {
		return err
	}
	drops, known, err := h.restorePlan(ctx, dbURL)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	// BEGIN and COMMIT are written here and not left to psql -1: that would
	// commit half a restore when its input ends early.
	psql := exec.CommandContext(ctx, "psql", "-X", "-q", "-v", "ON_ERROR_STOP=1", "-o", "/dev/null") // #nosec G204 -- fixed program and arguments
	psql.Env = env
	var psqlErr, restoreErr bytes.Buffer
	psql.Stderr = &psqlErr
	in, err := psql.StdinPipe()
	if err != nil {
		return err
	}
	args := []string{"-f", "-", "--no-owner"}
	if !forGood {
		args = append(args, "--schema-only")
	}
	rest := exec.CommandContext(ctx, "pg_restore", append(args, path)...) // #nosec G204 -- fixed program, our own path
	rest.Env, rest.Stderr = env, &restoreErr
	sql, err := rest.StdoutPipe()
	if err != nil {
		return err
	}
	if err := psql.Start(); err != nil {
		return fmt.Errorf("psql: %w", err)
	}
	wait := ""
	if !forGood {
		// the console is stopped: another program that holds a table must
		// not keep it so. Refused, the old version simply starts again.
		wait = "SET LOCAL lock_timeout = '30s';\n"
	}
	_, werr := io.WriteString(in, "BEGIN;\n"+wait+strings.Join(drops, ";\n")+";\n")
	rerr := rest.Start()
	if rerr == nil {
		if werr == nil {
			werr = copySQL(in, sql, known)
		}
		if werr != nil {
			_ = rest.Process.Kill() // psql has ended: nobody reads the rest
		}
		rerr = rest.Wait()
	}
	if werr == nil && rerr == nil {
		end := "ROLLBACK;\n"
		if forGood {
			end = "COMMIT;\n"
		}
		_, werr = io.WriteString(in, end)
	}
	_ = in.Close()
	perr := psql.Wait()
	switch {
	case perr != nil:
		return fmt.Errorf("psql: %v: %s", perr, pgError(psqlErr.String()))
	case rerr != nil:
		return fmt.Errorf("pg_restore: %v: %s", rerr, pgError(restoreErr.String()))
	}
	return werr
}

// restorePlan are the statements that empty PassZit's part of the database,
// and the settings the server knows.
func (h *Helper) restorePlan(ctx context.Context, dbURL string) (drops []string, known map[string]bool, err error) {
	c, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return nil, nil, err
	}
	defer c.Close(ctx)
	tx, err := c.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if drops, err = resetStatements(ctx, tx, h.before); err != nil {
		return nil, nil, err
	}
	rows, err := tx.Query(ctx, `SELECT name FROM pg_settings`)
	if err != nil {
		return nil, nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, nil, err
	}
	known = map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	if !known["client_encoding"] {
		return nil, nil, errors.New("the settings of the database server cannot be read")
	}
	return drops, known, nil
}

var setLine = regexp.MustCompile(`^SET ([a-z_]+) = [^;]*;\s*$`)

// copySQL copies the script of pg_restore. A pg_restore newer than the
// server sets things the server does not know (17 sets transaction_timeout,
// which 16 refuses): those lines at the head of the script, before the first
// table, are left out.
func copySQL(w io.Writer, r io.Reader, known map[string]bool) error {
	br := bufio.NewReaderSize(r, 1<<16)
	for {
		l, err := br.ReadString('\n')
		if m := setLine.FindStringSubmatch(l); m == nil || known[m[1]] {
			if _, werr := io.WriteString(w, l); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if strings.HasPrefix(l, "CREATE ") || strings.HasPrefix(l, "COPY ") {
			break
		}
	}
	_, err := io.Copy(w, br)
	return err
}
