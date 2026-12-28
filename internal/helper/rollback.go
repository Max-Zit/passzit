package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// RollbackFile (in the helper's cache directory, which only root can write)
// notes a rollback that is not finished: the database may be empty or the
// program the wrong one. While it is there passzit-server.service does not
// start (ConditionPathExists) — the console would make a new, empty database
// of what is left — and passzit-rollback.service goes on with it, at boot
// and every few minutes.
const RollbackFile = "rollback.json"

// rollbackJob is what a rollback needs to be done again from the start.
type rollbackJob struct {
	Version string    `json:"version"` // to go back to
	Failed  string    `json:"failed"`  // the version that did not work
	Cause   string    `json:"cause"`
	Format  string    `json:"format"`
	Program string    `json:"program"` // kept copy of the old program
	Dump    string    `json:"dump"`    // database backup made before the update
	Before  []string  `json:"before,omitempty"`
	Started time.Time `json:"started"`
	// Installed: the old package and program are back, only the database is left.
	Installed bool `json:"installed"`
}

// preparedPath is the note while an update runs: it stops nothing. A rollback
// only has to give it its real name.
func (h *Helper) preparedPath() string { return filepath.Join(h.CacheDir, "rollback-prepared.json") }

func (h *Helper) rollbackPath() string { return filepath.Join(h.CacheDir, RollbackFile) }

func (h *Helper) rollbackPending() bool {
	_, err := os.Lstat(h.rollbackPath())
	return err == nil
}

// saveNote writes a note and makes sure that it is on the disk.
func (h *Helper) saveNote(path string, j rollbackJob) error {
	b, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- the helper's own directory
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return h.renameNote(tmp, path)
}

func (h *Helper) renameNote(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if d, err := os.Open(h.CacheDir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// errNoNote: a rollback did not begin because its note could not be written.
var errNoNote = errors.New("the rollback could not begin")

// rollback puts back the previous package, program and database, with the
// console stopped. The note is there from before the first step until the
// last one has worked. What went wrong is returned; then the console must
// not start.
func (h *Helper) rollback(ctx context.Context, j rollbackJob) error {
	if !j.Installed {
		if !h.rollbackPending() {
			if err := h.renameNote(h.preparedPath(), h.rollbackPath()); err != nil {
				return fmt.Errorf("%w: %v", errNoNote, err)
			}
			// with the reason in it, when there is room for that
			_ = h.saveNote(h.rollbackPath(), j)
		}
		if prev := packageFile(filepath.Join(h.CacheDir, "packages"), j.Version, j.Format); fileExists(prev) {
			if err := h.installPackage(ctx, j.Format, j.Version, prev); err != nil {
				h.logf("the package of %s did not install again (%v); putting its program back", j.Version, err)
			}
		}
		// Also without the old package the package database may still show
		// the new version: the next Install then reinstalls it (installPackage).
		if err := copyFile(j.Program, h.path(h.Binary), 0o755); err != nil {
			return fmt.Errorf("program: %w", err)
		}
		j.Installed = true
		_ = h.saveNote(h.rollbackPath(), j) // else this part is done again
	}
	h.before = nil
	if j.Before != nil {
		h.before = map[string]bool{}
		for _, n := range j.Before {
			h.before[n] = true
		}
	}
	restore := h.restoreDB
	if h.Restore != nil {
		restore = h.Restore
	}
	if err := restore(ctx, h.env()["PASSZIT_DB"], j.Dump); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if err := os.Remove(h.rollbackPath()); err != nil {
		return fmt.Errorf("note for the rollback: %w", err)
	}
	return nil
}

// Resume goes on with a rollback that did not finish (started by
// passzit-rollback.service); without one it does nothing. After an error
// systemd starts it again later.
func (h *Helper) Resume(ctx context.Context) error {
	b, err := readFile(h.rollbackPath(), 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var j rollbackJob
	if err := json.Unmarshal(b, &j); err != nil || j.Version == "" || j.Dump == "" {
		return errors.New("unreadable note of the rollback in " + h.rollbackPath())
	}
	h.logf("going on with the rollback to %s that began %s", j.Version, j.Started.Format(time.RFC3339))
	if d, err := h.openDir(); err == nil && d != nil {
		defer d.Close()
		h.hdir = d
		defer func() { h.hdir = nil }()
	}
	res := Result{Action: ActionUpdate, Version: j.Failed, Started: j.Started}
	if err := h.stopServer(ctx); err != nil {
		return err
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTime)
	defer cancel()
	rerr := h.rollback(rctx, j)
	res.Status, res.Message = j.outcome(rerr)
	if err := h.finish(res); err != nil {
		h.logf("the result was not written: %v", err)
	}
	if rerr != nil {
		return rerr
	}
	// (not waited for: at boot the console waits for this unit to end)
	_, _ = h.Run(rctx, "systemctl", "start", "--no-block", "passzit-server")
	return nil
}

// outcome is the result of the update after its rollback ended with err.
func (j rollbackJob) outcome(err error) (status, message string) {
	msg := fmt.Sprintf("the update to %s failed (%s); ", j.Failed, j.Cause)
	if err == nil {
		return "rolled-back", msg + "version " + j.Version + " is running again"
	}
	if errors.Is(err, errNoNote) {
		return "failed", msg + err.Error() + ". The database as it was before the update is in " + j.Dump
	}
	return "failed", msg + "the rollback was incomplete: " + strings.TrimSpace(err.Error()) +
		". PassZit stays stopped and the server tries again every few minutes. The database as it was before the update is in " + j.Dump
}

// stopServer stops a console that runs although it should not. It does not
// wait for systemd's job, which could itself wait for this unit.
func (h *Helper) stopServer(ctx context.Context) error {
	for i := 0; i < 90; i++ {
		if _, err := h.Run(ctx, "systemctl", "is-active", "--quiet", "passzit-server"); err != nil {
			return nil // not active
		}
		if i == 0 {
			_, _ = h.Run(ctx, "systemctl", "stop", "--no-block", "passzit-server")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the console does not stop")
}

// RollbackUnfinished tells the console user or root whether a rollback is
// left to do: the note itself lies in a folder only root can read, so the
// last result says it too.
func RollbackUnfinished(dataDir string) bool {
	if _, err := os.Lstat(filepath.Join("/var/cache/passzit", RollbackFile)); err == nil {
		return true
	} else if errors.Is(err, os.ErrNotExist) {
		return false
	}
	r, err := ReadResult(dataDir)
	return err == nil && r.Rollback
}
