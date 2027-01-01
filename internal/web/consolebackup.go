package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/backup"
)

// Backups of the console itself: the database with the secret key and the
// console certificate, written to data-dir/backups on a schedule (and on
// request), always encrypted with the backup passphrase, optionally copied
// to an SFTP folder. The vaults in it stay end-to-end encrypted; the
// passphrase protects the server secrets (2FA secrets, sessions). A
// restore runs with the server stopped (passzit-server -restore, or the
// appliance setup menu).

const (
	settingBackup = "backup"
	// settingBackupResult is how the last backup went: apart from the
	// settings, which an administrator may be saving at that moment.
	settingBackupResult = "backup_result"
	// settingBackupWatch is the state of warnOldBackup.
	settingBackupWatch = "backup_watch"
	sealBackupKey      = "settings.backup.passphrase"
	sealSFTPPass       = "settings.backup.sftp.password"
	sealSFTPKey        = "settings.backup.sftp.key"
)

// BackupSettings control the console backups. The passphrase and the SFTP
// password and key are sealed with the server's secret key.
type BackupSettings struct {
	Enabled    bool   `json:"enabled"`
	Hour       int    `json:"hour"`
	Keep       int    `json:"keep"`
	Passphrase string `json:"passphrase,omitempty"`
	SFTP       struct {
		Enabled  bool   `json:"enabled"`
		Host     string `json:"host"`
		Port     int    `json:"port"`
		User     string `json:"user"`
		Password string `json:"password,omitempty"`
		Key      string `json:"key,omitempty"`
		Dir      string `json:"dir"`
		HostKey  string `json:"host_key"`
	} `json:"sftp"`
	// (kept with the settings before 0.9.23)
	BackupResult
}

// BackupResult is how the last backups went.
type BackupResult struct {
	LastRun   time.Time `json:"last_run"`
	LastOK    bool      `json:"last_ok"`
	LastError string    `json:"last_error,omitempty"`
	LastFile  string    `json:"last_file,omitempty"`
	LastSize  int64     `json:"last_size,omitempty"`
	LastCopy  string    `json:"last_copy,omitempty"` // SFTP result of the last backup
	// LastOKAt is the start of the last backup that worked (copy included).
	LastOKAt time.Time `json:"last_ok_at,omitzero"`
	// LastLocalAt is the start of the last backup written on this server,
	// whatever became of its copy.
	LastLocalAt time.Time `json:"last_local_at,omitzero"`
}

// lastGood is the time of the last backup that is good enough: with the
// SFTP copy on, one that was also copied.
func (b BackupSettings) lastGood() time.Time {
	t := b.LastOKAt
	if t.IsZero() && b.LastOK { // backups made before 0.9.12
		t = b.LastRun
	}
	if !b.SFTP.Enabled && b.LastLocalAt.After(t) {
		t = b.LastLocalAt
	}
	return t
}

// backupSettings reads the settings. After an error they must not be saved:
// the defaults would replace the passphrase and the SFTP folder.
func (s *Server) backupSettings(ctx context.Context) (BackupSettings, error) {
	b := BackupSettings{Hour: 2, Keep: 7}
	if err := s.store.GetSetting(ctx, settingBackup, &b); err != nil {
		return BackupSettings{}, fmt.Errorf("the backup settings cannot be read: %w", err)
	}
	var last *BackupResult
	if err := s.store.GetSetting(ctx, settingBackupResult, &last); err != nil {
		return BackupSettings{}, fmt.Errorf("the result of the last backup cannot be read: %w", err)
	}
	if last != nil {
		b.BackupResult = *last
	}
	if b.Keep < 1 {
		b.Keep = 7
	}
	return b, nil
}

// backupRunner allows one backup at a time.
type backupRunner struct {
	mu      sync.Mutex
	running bool
}

func (s *Server) backupDir() string { return filepath.Join(s.DataDir, "backups") }

// RunBackups starts the scheduled backup once a day at the set hour and
// warns when there has been no good backup for days.
func (s *Server) RunBackups(ctx context.Context) {
	if s.DataDir == "" {
		return
	}
	b, err := s.backupSettings(ctx)
	if err != nil {
		s.log.Error("console backup", "err", err)
		return
	}
	now := s.now().Local()
	last := b.LastRun.Local()
	if b.Enabled && now.Hour() == b.Hour && (last.Year() != now.Year() || last.YearDay() != now.YearDay()) {
		s.startBackup("system")
	}
	s.warnOldBackup(ctx, b)
}

const (
	backupMaxAge  = 48 * time.Hour
	backupMaxTime = 6 * time.Hour // the longest a backup may run
)

// backupWatch is what warnOldBackup remembers.
type backupWatch struct {
	Since    time.Time `json:"since,omitzero"`    // daily backups are on since
	Notified time.Time `json:"notified,omitzero"` // the last notice
}

// warnOldBackup tells the administrators, at most once a day, that daily
// backups are on but the last good one is older than two days. A failed
// backup sends its own mail; this one also covers backups that do not run at
// all.
func (s *Server) warnOldBackup(ctx context.Context, b BackupSettings) {
	var was backupWatch
	if err := s.store.GetSetting(ctx, settingBackupWatch, &was); err != nil {
		s.log.Error("console backup", "err", err)
		return
	}
	now, w := s.now(), was
	switch {
	case !b.Enabled:
		w = backupWatch{}
	case w.Since.IsZero():
		w.Since = now // just switched on: the first backup gets its two days
	}
	good := b.lastGood()
	from, limit := good, backupMaxAge
	if w.Since.After(from) {
		from = w.Since
	}
	if s.backupRunning() {
		limit += backupMaxTime // it may still become the good one
	}
	since := now.Sub(w.Notified)
	warn := b.Enabled && now.Sub(from) > limit && (since < 0 || since >= 24*time.Hour)
	if warn {
		w.Notified = now
	}
	if w != was {
		// Not remembered means not sent: otherwise it would go out every 5 minutes.
		if err := s.store.SetSetting(ctx, settingBackupWatch, w); err != nil {
			s.log.Error("console backup", "err", err)
			return
		}
	}
	if !warn {
		return
	}
	line, detail := []any{"Daily backups of the PassZit console are on, but none has worked yet."}, "no console backup has worked yet"
	if !good.IsZero() {
		at := good.Local().Format("2006-01-02 15:04")
		line, detail = []any{"The last good backup of the PassZit console is from %s.", at}, "the last good console backup is from "+at
	}
	lines := [][]any{line}
	if b.SFTP.Enabled && b.LastLocalAt.After(good) {
		at := b.LastLocalAt.Local().Format("2006-01-02 15:04")
		lines = append(lines, []any{"Backups are still written on the server (the last one on %s), but their copy to the SFTP folder fails.", at})
		detail += "; the last one without its SFTP copy is from " + at
	}
	lines = append(lines, []any{"Check the backup under Settings → Console backup. This notice comes once a day until a backup works."})
	s.log.Warn("console backup is old", "detail", detail)
	s.notifyAdmins(ctx, mailText{Subject: "There is no recent console backup", Lines: lines}, "/settings/backup")
	if err := s.store.Audit(ctx, "system", "", "backup.old", "settings", detail); err != nil {
		s.log.Error("audit log write failed", "action", "backup.old", "err", err)
	}
}

// startBackup runs a backup in the background; false when one runs.
func (s *Server) startBackup(by string) bool {
	s.backups.mu.Lock()
	if s.backups.running {
		s.backups.mu.Unlock()
		return false
	}
	s.backups.running = true
	s.backups.mu.Unlock()
	go func() { // #nosec G118 -- a backup outlives the request or tick that started it
		defer func() {
			s.backups.mu.Lock()
			s.backups.running = false
			s.backups.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), backupMaxTime)
		defer cancel()
		s.runBackup(ctx, by)
	}()
	return true
}

func (s *Server) backupRunning() bool {
	s.backups.mu.Lock()
	defer s.backups.mu.Unlock()
	return s.backups.running
}

// runBackup writes one backup, prunes the old ones, copies it to SFTP and
// records the outcome (audit log; an alert email when it fails).
func (s *Server) runBackup(ctx context.Context, by string) {
	start := s.now()
	b, err := s.backupSettings(ctx)
	var name string
	var size int64
	if err == nil {
		name, size, err = s.writeBackup(ctx, b, start)
	}
	b.LastRun, b.LastOK, b.LastError, b.LastCopy = start, err == nil, "", ""
	if err != nil {
		b.LastError = clip(err.Error(), 500)
	} else {
		s.pruneBackups(name, b.Keep)
		if b.SFTP.Enabled {
			if cerr := s.copyBackup(ctx, b, name); cerr != nil {
				b.LastOK, b.LastCopy = false, clip("SFTP: "+cerr.Error(), 500)
			} else {
				b.LastCopy = "ok"
			}
		}
	}
	// The outcome is recorded also when the backup ran out of time.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
	defer cancel()
	now, serr := s.backupSettings(ctx)
	if serr == nil {
		fresh := now.BackupResult
		fresh.LastRun, fresh.LastOK, fresh.LastError, fresh.LastCopy = b.LastRun, b.LastOK, b.LastError, b.LastCopy
		if err == nil {
			fresh.LastFile, fresh.LastSize, fresh.LastLocalAt = name, size, start
		}
		if b.LastOK {
			fresh.LastOKAt = start
		}
		serr = s.store.SetSetting(ctx, settingBackupResult, fresh)
	}
	if serr != nil {
		s.log.Error("the result of the console backup is not saved", "err", serr)
	}
	switch {
	case err != nil:
		s.log.Error("console backup failed", "err", err)
		s.notifyAdmins(ctx, mailText{Subject: "The console backup failed", Lines: [][]any{{"The backup of the PassZit console failed: %s", b.LastError}}}, "/settings/backup")
		_ = s.store.Audit(ctx, by, "", "backup.failed", "settings", "console backup failed: "+b.LastError)
	case b.LastCopy != "" && b.LastCopy != "ok":
		s.notifyAdmins(ctx, mailText{Subject: "The copy of the console backup failed", Lines: [][]any{{"The backup %s was written, but its copy failed: %s", name, b.LastCopy}}}, "/settings/backup")
		_ = s.store.Audit(ctx, by, "", "backup.create", "settings", "console backup "+name+" ("+formatBytes(uint64(size))+"); copy failed: "+b.LastCopy) // #nosec G115 -- a file size
	default:
		_ = s.store.Audit(ctx, by, "", "backup.create", "settings", "console backup "+name+" ("+formatBytes(uint64(size))+")") // #nosec G115 -- a file size
	}
}

// writeBackup writes the backup file through a temporary name.
func (s *Server) writeBackup(ctx context.Context, b BackupSettings, at time.Time) (string, int64, error) {
	dir := s.backupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	if b.Passphrase == "" {
		return "", 0, errors.New("set a backup passphrase first: backups are always encrypted")
	}
	pass, err := s.store.OpenSecret(sealBackupKey, b.Passphrase)
	if err != nil {
		return "", 0, errors.New("the backup passphrase cannot be read; set it again")
	}
	name := backup.FileName(at.Local())
	tmp := filepath.Join(dir, name+".part")
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- our own folder and name
	if err != nil {
		return "", 0, err
	}
	_, err = backup.Create(ctx, s.store, s.DataDir, dir, s.Version, pass, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		return "", 0, err
	}
	st, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return "", 0, err
	}
	return name, st.Size(), nil
}

// backupFile is a backup in the local folder.
type backupFile struct {
	Name      string
	Size      uint64
	At        time.Time
	Encrypted bool
}

// localBackups lists the backups, newest first (also copies brought back
// from the SFTP folder, whose names hold the server id).
func (s *Server) localBackups() []backupFile {
	ents, err := os.ReadDir(s.backupDir())
	if err != nil {
		return nil
	}
	var out []backupFile
	for _, e := range ents {
		n := e.Name()
		if !e.Type().IsRegular() || !strings.HasPrefix(n, backup.NamePrefix) || !strings.HasSuffix(n, backup.Ext) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		bf := backupFile{Name: n, Size: uint64(info.Size()), At: info.ModTime()} // #nosec G115 -- a file size
		if f, err := os.Open(filepath.Join(s.backupDir(), n)); err == nil {      // #nosec G304 -- our own folder
			head := make([]byte, 7)
			_, _ = io.ReadFull(f, head)
			bf.Encrypted = backup.IsEncrypted(head)
			_ = f.Close()
		}
		out = append(out, bf)
	}
	slices.SortFunc(out, func(a, b backupFile) int { return backup.CompareNames(b.Name, a.Name) })
	return out
}

// pruneBackups keeps current, the backup just written, and the newest others
// up to keep in all (and removes left-over parts).
func (s *Server) pruneBackups(current string, keep int) {
	var names []string
	for _, f := range s.localBackups() {
		names = append(names, f.Name)
	}
	for _, n := range backup.Superfluous(names, current, keep) {
		_ = os.Remove(filepath.Join(s.backupDir(), n))
	}
	if ents, err := os.ReadDir(s.backupDir()); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".part") || strings.HasSuffix(e.Name(), ".tmp") {
				if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 7*time.Hour {
					_ = os.Remove(filepath.Join(s.backupDir(), e.Name()))
				}
			}
		}
	}
}

// sftpOf opens the sealed SFTP secrets of the settings.
func (s *Server) sftpOf(b BackupSettings) (backup.SFTP, error) {
	c := backup.SFTP{Host: b.SFTP.Host, Port: b.SFTP.Port, User: b.SFTP.User, Dir: b.SFTP.Dir, HostKey: b.SFTP.HostKey}
	var err error
	if b.SFTP.Password != "" {
		if c.Password, err = s.store.OpenSecret(sealSFTPPass, b.SFTP.Password); err != nil {
			return c, uiMsg("The SFTP password cannot be read; set it again.")
		}
	}
	if b.SFTP.Key != "" {
		if c.Key, err = s.store.OpenSecret(sealSFTPKey, b.SFTP.Key); err != nil {
			return c, uiMsg("The SFTP key cannot be read; set it again.")
		}
	}
	return c, nil
}

func (s *Server) copyBackup(ctx context.Context, b BackupSettings, name string) error {
	c, err := s.sftpOf(b)
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(s.backupDir(), name)) // #nosec G304 -- our own folder and name
	if err != nil {
		return err
	}
	defer f.Close()
	id, err := s.store.InstanceID(ctx)
	if err != nil {
		return err
	}
	return backup.UploadSFTP(ctx, c, name, id, b.Keep, f)
}

// ---- pages

type backupData struct {
	S       BackupSettings
	Files   []backupFile
	Hours   []int
	Running bool
	HasPass bool
	HasPw   bool
	HasKey  bool
}

func (s *Server) handleBackupSettings(w http.ResponseWriter, r *http.Request) {
	b, err := s.backupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hours := make([]int, 24)
	for i := range hours {
		hours[i] = i
	}
	d := &backupData{S: b, Files: s.localBackups(), Hours: hours, Running: s.backupRunning(),
		HasPass: b.Passphrase != "", HasPw: b.SFTP.Password != "", HasKey: b.SFTP.Key != ""}
	d.S.Passphrase, d.S.SFTP.Password, d.S.SFTP.Key = "", "", ""
	s.render(w, r, http.StatusOK, "backup", &Page{Title: "Console backup", Nav: "settings", Data: d})
}

// backupSecrets are the settings that decide who can read a backup.
type backupSecrets struct {
	Passphrase string `json:"passphrase"`
	Copy       bool   `json:"sftp_enabled"`
	Host       string `json:"sftp_host"`
	Port       int    `json:"sftp_port"`
	User       string `json:"sftp_user"`
	Password   string `json:"sftp_password"`
	Key        string `json:"sftp_key"`
	Dir        string `json:"sftp_dir"`
}

// backupForm is all the page sets: a held request changes all of it, so the
// second administrator sees all of it.
type backupForm struct {
	Enabled bool `json:"backup_enabled"`
	Hour    int  `json:"backup_hour"`
	Keep    int  `json:"backup_keep"`
	backupSecrets
}

func formOf(b BackupSettings) backupForm {
	return backupForm{Enabled: b.Enabled, Hour: b.Hour, Keep: b.Keep, backupSecrets: secretsOf(b)}
}

func secretsOf(b BackupSettings) backupSecrets {
	f := b.SFTP
	if f.Port == 0 {
		f.Port = 22 // what the form shows and saves
	}
	return backupSecrets{Passphrase: b.Passphrase, Copy: f.Enabled, Host: f.Host, Port: f.Port, User: f.User, Password: f.Password, Key: f.Key, Dir: f.Dir}
}

func (s *Server) handleBackupSave(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/backup"
	b, err := s.backupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	old := formOf(b)
	b.Enabled = r.PostFormValue("enabled") == "1"
	b.Hour, _ = strconv.Atoi(r.PostFormValue("hour"))
	b.Keep, _ = strconv.Atoi(r.PostFormValue("keep"))
	if b.Hour < 0 || b.Hour > 23 || b.Keep < 1 || b.Keep > 90 {
		s.redirectErr(w, r, back, "Keep 1–90 backups.")
		return
	}
	switch p := r.PostFormValue("passphrase"); {
	case p != "":
		if len(p) < 12 {
			s.redirectErr(w, r, back, "The passphrase needs at least 12 characters.")
			return
		}
		if p != r.PostFormValue("passphrase2") {
			s.redirectErr(w, r, back, "The passphrases do not match.")
			return
		}
		b.Passphrase = s.store.SealSecret(sealBackupKey, p)
	}
	b.SFTP.Enabled = r.PostFormValue("sftp_enabled") == "1"
	was := b.SFTP
	host := strings.TrimSpace(r.PostFormValue("sftp_host"))
	if host != b.SFTP.Host {
		b.SFTP.HostKey = "" // another server: trust its key again
	}
	b.SFTP.Host = host
	b.SFTP.Port, _ = strconv.Atoi(r.PostFormValue("sftp_port"))
	b.SFTP.User = strings.TrimSpace(r.PostFormValue("sftp_user"))
	b.SFTP.Dir = strings.TrimSpace(r.PostFormValue("sftp_dir"))
	if pw := r.PostFormValue("sftp_password"); pw != "" {
		b.SFTP.Password = s.store.SealSecret(sealSFTPPass, pw)
	} else if r.PostFormValue("sftp_password_clear") == "1" {
		b.SFTP.Password = ""
	}
	if k := strings.TrimSpace(r.PostFormValue("sftp_key")); k != "" {
		b.SFTP.Key = s.store.SealSecret(sealSFTPKey, k+"\n")
	} else if r.PostFormValue("sftp_key_clear") == "1" {
		b.SFTP.Key = ""
	}
	if b.SFTP.Port == 0 {
		b.SFTP.Port = 22
	}
	if b.SFTP.Password != "" && b.SFTP.Password == was.Password && (b.SFTP.Host != was.Host || b.SFTP.Port != was.Port || b.SFTP.User != was.User) {
		s.redirectErr(w, r, back, errSecretMoved)
		return
	}
	if b.SFTP.Enabled && (b.SFTP.Host == "" || b.SFTP.User == "" || (b.SFTP.Password == "" && b.SFTP.Key == "") || b.SFTP.Port < 1 || b.SFTP.Port > 65535) {
		s.redirectErr(w, r, back, "The SFTP copy needs a server, a user and a password or key.")
		return
	}
	if strings.ContainsAny(b.SFTP.Host+b.SFTP.User+b.SFTP.Dir, "\r\n\x00") {
		s.redirectErr(w, r, back, "Unknown action.")
		return
	}
	// Whoever sets the passphrase or the folder can take the secret key and
	// the database of the server with the next backup.
	if now := formOf(b); now.backupSecrets != old.backupSecrets {
		if msg := s.freshCode(r, "console backup"); msg != "" {
			s.redirectErr(w, r, back, msg)
			return
		}
		if s.holdForApproval(w, r, approval{"settings.backup", "change the passphrase or the SFTP folder of the console backup", back, approvalState(old), settingChanges(old, now)}) {
			return
		}
	}
	if err := s.store.SetSetting(r.Context(), settingBackup, b); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.backup", "settings",
		"console backup: daily %v at %02d:00, keep %d, encrypted %v, SFTP %v %s", b.Enabled, b.Hour, b.Keep, b.Passphrase != "", b.SFTP.Enabled, b.SFTP.Host)
	if b.SFTP.Enabled && b.SFTP.HostKey == "" {
		s.redirect(w, r, back, "Saved. Test the SFTP connection to trust the server's key.")
		return
	}
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handleBackupRun(w http.ResponseWriter, r *http.Request) {
	if !s.startBackup(userFrom(r).Email) {
		s.redirectErr(w, r, "/settings/backup", "A backup is running already.")
		return
	}
	s.redirect(w, r, "/settings/backup", "The backup runs; this page shows the result when it is done.")
}

// handleBackupTest connects to the SFTP folder; the first successful test
// trusts the server's host key (the administrator sees its fingerprint).
func (s *Server) handleBackupTest(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/backup"
	b, err := s.backupSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	c, err := s.sftpOf(b)
	if err != nil {
		s.redirectErr(w, r, back, err.Error())
		return
	}
	if c.Host == "" {
		s.redirectErr(w, r, back, "Save the SFTP server first.")
		return
	}
	trust := r.PostFormValue("trust") == "1" && b.SFTP.HostKey == "" // a trusted key is not replaced here
	if trust {
		c.HostKey = r.PostFormValue("fingerprint")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	fp, err := backup.TestSFTP(ctx, c)
	var hk *backup.ErrHostKey
	switch {
	case errors.As(err, &hk) && b.SFTP.HostKey == "" && !trust:
		s.render(w, r, http.StatusOK, "backuptrust", &Page{Title: "Console backup", Nav: "settings", Data: map[string]string{"Host": c.Host, "Fingerprint": hk.Fingerprint}})
		return
	case err != nil:
		s.redirectErr(w, r, back, fmt.Sprintf(translate(s.lang(r, userFrom(r)), "SFTP test failed: %s"), err))
		return
	}
	if b.SFTP.HostKey != fp {
		// The test took a while: save only the key, into the settings as they are
		// now, and not while somebody else saves them.
		release, ok := s.takeTurn(r.Context())
		if !ok {
			s.redirectErr(w, r, back, msgTurnTaken)
			return
		}
		defer release()
		host := b.SFTP.Host
		if b, err = s.backupSettings(r.Context()); err != nil {
			s.serverError(w, r, err)
			return
		}
		if b.SFTP.Host != host {
			s.redirectErr(w, r, back, "The SFTP server was changed during the test; test it again.")
			return
		}
		b.SFTP.HostKey = fp
		if err := s.store.SetSetting(r.Context(), settingBackup, b); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "settings.backup", "settings", "trusted the SFTP host key %s of %s", fp, c.Host)
	}
	s.redirect(w, r, back, "The SFTP folder works.")
}

// backupByName finds a local backup by its name (only names from the list).
func (s *Server) backupByName(name string) *backupFile {
	for _, f := range s.localBackups() {
		if f.Name == name {
			return &f
		}
	}
	return nil
}

// handleBackupFile asks for an authenticator code before a download.
func (s *Server) handleBackupFile(w http.ResponseWriter, r *http.Request) {
	s.showBackupFile(w, r, http.StatusOK, "")
}

func (s *Server) showBackupFile(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	f := s.backupByName(r.PathValue("name"))
	if f == nil {
		s.notFound(w, r)
		return
	}
	p := &Page{Title: "Console backup", Nav: "settings", Data: f}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "backupfile", p)
}

func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	f := s.backupByName(r.PathValue("name"))
	if f == nil {
		s.notFound(w, r)
		return
	}
	if msg := s.freshCode(r, "console backup download"); msg != "" {
		s.showBackupFile(w, r, http.StatusBadRequest, msg)
		return
	}
	file, err := os.Open(filepath.Join(s.backupDir(), f.Name)) // #nosec G304 -- a name from our own list
	if err != nil {
		s.notFound(w, r)
		return
	}
	defer file.Close()
	s.audit(r, "backup.download", "settings", "downloaded the console backup %s", f.Name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
	w.Header().Set("Content-Length", strconv.FormatUint(f.Size, 10))
	slowLine(w, int64(min(f.Size, 1<<40))) // #nosec G115 -- bounded
	_, _ = io.Copy(w, file)
}

func (s *Server) handleBackupDelete(w http.ResponseWriter, r *http.Request) {
	f := s.backupByName(r.PostFormValue("name"))
	if f == nil {
		s.redirectErr(w, r, "/settings/backup", "Unknown action.")
		return
	}
	if err := os.Remove(filepath.Join(s.backupDir(), f.Name)); err != nil {
		s.redirectErr(w, r, "/settings/backup", err.Error())
		return
	}
	s.audit(r, "backup.delete", "settings", "deleted the console backup %s", f.Name)
	s.redirect(w, r, "/settings/backup", "Deleted.")
}

// LastBytes is the size of the last backup, for the page.
func (b BackupSettings) LastBytes() uint64 { return uint64(max(b.LastSize, 0)) } // #nosec G115 -- non-negative

// clip shortens a message for the settings (at a character boundary).
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n] + "…"
}

func formatBytes(n uint64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := uint64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

// Bytes formats a size for the pages.
func (p *Page) Bytes(n uint64) string { return formatBytes(n) }
