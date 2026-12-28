// Package helper is the root side of the console: the console runs as the
// unprivileged passzit user and asks for the few things that need root
// (installing a new version, the time zone, the appliance's network) by
// writing request.json into <data-dir>/helper. A systemd path unit then
// starts "passzit-server --helper", which does the work and writes
// result.json.
//
// The helper trusts nothing in the request beyond the wish itself: a new
// version must be a release signed with a PassZit release key (checked
// again here, on files only root can write) and newer than the installed
// one; time zones and network settings are validated.
package helper

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Actions.
const (
	ActionUpdate   = "update"
	ActionTimeZone = "timezone"
	ActionNetwork  = "network"
	ActionRestart  = "restart"
)

// Request is what the console asks for.
type Request struct {
	Action  string `json:"action"`
	Version string `json:"version,omitempty"`
	// Channel is the update channel the version was found in (a mirror
	// keeps release candidates in a folder of their own).
	Channel     string         `json:"channel,omitempty"`
	TimeZone    string         `json:"timezone,omitempty"`
	Network     *NetworkConfig `json:"network,omitempty"`
	RequestedBy string         `json:"requested_by"`
	At          time.Time      `json:"at"`
}

// Result is what the helper did.
type Result struct {
	Action   string    `json:"action"`
	Status   string    `json:"status"` // running, done, failed, rolled-back, not-started (an update that changed nothing)
	Message  string    `json:"message"`
	Version  string    `json:"version,omitempty"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished,omitempty"`
	// Rollback: a rollback is not finished; passzit-server does not start.
	Rollback bool `json:"rollback,omitempty"`
	restart  bool // restart the console after writing the result
	resume   bool // a rollback is left to finish (passzit-rollback.service)
}

// Files in <data-dir>/helper.
const (
	RequestFile = "request.json"
	ResultFile  = "result.json"
	// ServerFile is written by the console at start: where it listens, so
	// the helper can check that it came back after an update.
	ServerFile = "server.json"
)

// ServerInfo is ServerFile.
type ServerInfo struct {
	Version    string `json:"version"`
	MgmtListen string `json:"mgmt_listen"`
	// ProbeKey is a random secret of this console run: the health probe
	// sends it in ProbeHeader so its GET /login passes the allow-list even
	// when loopback is a trusted proxy or the console listens on an
	// address its own list does not allow.
	ProbeKey string `json:"probe_key,omitempty"`
}

// ProbeHeader carries ServerInfo.ProbeKey.
const ProbeHeader = "X-PassZit-Probe"

// Helper does the work. The fields let tests use a temporary root and a
// fake command runner.
type Helper struct {
	DataDir  string // /var/lib/passzit
	CacheDir string // /var/cache/passzit (root only)
	Root     string // "" in production
	EnvFile  string // /etc/passzit/server.env
	Binary   string // /usr/bin/passzit-server
	Source   string // release location (default update.DefaultSource)
	Log      func(format string, args ...any)
	Run      func(ctx context.Context, name string, args ...string) ([]byte, error)
	// Healthy checks that the console answers (tests replace it).
	Healthy func(ctx context.Context) error
	// Dump and Restore back up and restore the database (tests replace them).
	Dump, Restore func(ctx context.Context, dbURL, path string) error
	// Check and Rehearse look, with Dump set, whether a rollback would work.
	Check    func(ctx context.Context, dbURL string) error
	Rehearse func(ctx context.Context, dbURL, path string) error

	// hdir is the helper directory while a request is handled, opened once
	// after checking it, so a swapped directory or link cannot redirect
	// what root reads and writes.
	hdir *os.Root
	// before lists the relations in the database's public schema when an
	// update began (see resetSchema).
	before map[string]bool
	// unfinished: dpkg was interrupted while it installed passzit-server.
	unfinished bool
	// held: the package is on hold (apt-mark hold).
	held bool
}

// RunCommand runs a program (the real Run).
func RunCommand(ctx context.Context, name string, args ...string) ([]byte, error) {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() // #nosec G204 -- fixed programs with validated arguments
	if err != nil {
		return out, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(lastLines(string(out), 5)))
	}
	return out, nil
}

func lastLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	if len(l) > n {
		l = l[len(l)-n:]
	}
	return strings.Join(l, " | ")
}

func (h *Helper) path(p string) string { return filepath.Join(h.Root, p) }

func (h *Helper) dir() string { return filepath.Join(h.DataDir, "helper") }

func (h *Helper) logf(format string, args ...any) {
	if h.Log != nil {
		h.Log(format, args...)
	}
}

// openDir opens the helper directory after checking that it is a real
// directory (not a link) of the console user or root; nil when there is
// none. The console user owns it and may replace it at any moment, so the
// opened directory is compared with the checked one.
func (h *Helper) openDir() (*os.Root, error) {
	data, err := os.Lstat(h.DataDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	fi, err := os.Lstat(h.dir())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !data.IsDir() || !fi.IsDir() {
		return nil, errors.New("the helper directory is not a directory")
	}
	if uid, ok := ownerUID(fi); ok {
		if duid, _ := ownerUID(data); uid != 0 && uid != duid {
			return nil, errors.New("the helper directory has an unexpected owner")
		}
	}
	r, err := os.OpenRoot(h.dir())
	if err != nil {
		return nil, err
	}
	if st, err := r.Stat("."); err != nil || !os.SameFile(st, fi) {
		_ = r.Close()
		return nil, errors.New("the helper directory changed while it was opened")
	}
	return r, nil
}

// readRegular reads at most limit bytes of a regular file the console user
// may have written: never through a link, never blocking on a FIFO.
func readRegular(open func(flag int) (*os.File, error), limit int64) ([]byte, error) {
	f, err := open(os.O_RDONLY | noFollow | nonBlock)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		return nil, errors.New("file too large")
	}
	return b, err
}

// readFile is readRegular for a path.
func readFile(path string, limit int64) ([]byte, error) {
	return readRegular(func(flag int) (*os.File, error) {
		return os.OpenFile(path, flag, 0) // #nosec G304 -- fixed files of the data directory
	}, limit)
}

// Handle processes a pending request, if any.
func (h *Helper) Handle(ctx context.Context) error {
	d, err := h.openDir()
	if err != nil || d == nil {
		return err
	}
	defer d.Close()
	h.hdir = d
	defer func() { h.hdir = nil }()
	if _, err := d.Lstat(RequestFile); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := readRegular(func(flag int) (*os.File, error) { return d.OpenFile(RequestFile, flag, 0) }, 64<<10)
	// Remove it first: a request is handled once, even if it fails.
	_ = d.Remove(RequestFile)
	if err != nil {
		return fmt.Errorf("request: %w", err)
	}
	var req Request
	if err := json.Unmarshal(b, &req); err != nil {
		return h.finish(Result{Action: "unknown", Status: "failed", Message: "unreadable request", Started: time.Now().UTC()})
	}
	res := Result{Action: req.Action, Status: "running", Started: time.Now().UTC(), Version: req.Version}
	_ = h.write(res)
	h.logf("%s requested by %s", req.Action, req.RequestedBy)
	switch req.Action {
	case ActionUpdate:
		res = h.update(ctx, req, res)
	case ActionTimeZone:
		res = h.timeZone(ctx, req, res)
	case ActionNetwork:
		res = h.network(ctx, req, res)
	case ActionRestart:
		res.Status, res.Message, res.restart = "done", "the console restarts", true
	default:
		res.Status, res.Message = "failed", "unknown action"
	}
	err = h.finish(res)
	// The console reads the time zone and its ports when it starts.
	if res.restart {
		_, _ = h.Run(ctx, "systemctl", "restart", "passzit-server")
	}
	if res.resume {
		_, _ = h.Run(context.WithoutCancel(ctx), "systemctl", "start", "--no-block", "passzit-rollback.service")
	}
	return err
}

func (h *Helper) finish(res Result) error {
	res.Finished = time.Now().UTC()
	res.Rollback = h.rollbackPending()
	h.logf("%s: %s %s", res.Action, res.Status, res.Message)
	return h.write(res)
}

// write publishes the result for the console (world-readable, root-owned:
// the console reads it but cannot fake it for the next run).
func (h *Helper) write(res Result) error {
	b, _ := json.MarshalIndent(res, "", "  ")
	d := h.hdir
	if d == nil {
		return errors.New("the helper directory is not open")
	}
	// The directory belongs to the console user: never follow a link it
	// may have planted (O_EXCL also refuses an existing link), and replace
	// result.json by a rename, which replaces a link, not its target. All
	// of it inside the directory opened and checked by Handle.
	tmp := fmt.Sprintf("%s.%d.tmp", ResultFile, time.Now().UnixNano())
	f, err := d.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY|noFollow, 0o644)
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if err := f.Close(); werr == nil {
		werr = err
	}
	if werr != nil {
		_ = d.Remove(tmp)
		return werr
	}
	return d.Rename(tmp, ResultFile)
}

// ReadResult reads the last result (for the console).
func ReadResult(dataDir string) (*Result, error) {
	b, err := os.ReadFile(filepath.Join(dataDir, "helper", ResultFile)) // #nosec G304 -- our data directory
	if err != nil {
		return nil, err
	}
	var r Result
	return &r, json.Unmarshal(b, &r)
}

// Pending reports whether a request waits for the helper.
func Pending(dataDir string) bool {
	_, err := os.Stat(filepath.Join(dataDir, "helper", RequestFile))
	return err == nil
}

// Submit writes a request for the helper (the console side).
func Submit(dataDir string, req Request) error {
	d := filepath.Join(dataDir, "helper")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	req.At = time.Now().UTC()
	b, _ := json.Marshal(req)
	tmp := filepath.Join(d, RequestFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(d, RequestFile))
}

// Available reports whether this installation has the root helper (the
// Linux packages install its systemd units).
func Available() bool {
	for _, p := range []string{"/usr/lib/systemd/system/passzit-helper.path", "/lib/systemd/system/passzit-helper.path", "/etc/systemd/system/passzit-helper.path"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// WriteServerInfo is called by the console at start.
func WriteServerInfo(dataDir string, info ServerInfo) error {
	d := filepath.Join(dataDir, "helper")
	if err := os.MkdirAll(d, 0o750); err != nil {
		return err
	}
	b, _ := json.Marshal(info)
	return os.WriteFile(filepath.Join(d, ServerFile), b, 0o600)
}
