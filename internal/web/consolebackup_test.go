package web

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// backupSet reads the backup settings.
func backupSet(e *env) BackupSettings {
	e.t.Helper()
	b, err := e.srv.backupSettings(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

// backupEnv is a server with daily backups and administrators' mail on.
func backupEnv(t *testing.T) (*env, *client, *mailbox) {
	t.Helper()
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(e.srv.DataDir, store.SecretKeyFile), make([]byte, 32), 0o600); err != nil {
		t.Fatal(err)
	}
	box := &mailbox{}
	e.srv.MailSender = box.send
	admin := e.setupAdmin()
	if err := e.st.SetSetting(t.Context(), settingEmail, EmailSettings{Enabled: true, Host: "mail", Port: 587, Security: "starttls", From: "p@example.com", To: []string{"it@example.com"}}); err != nil {
		t.Fatal(err)
	}
	pass := "backup passphrase 42"
	admin.form("/settings/backup", url.Values{"enabled": {"1"}, "hour": {"2"}, "keep": {"3"}, "passphrase": {pass}, "passphrase2": {pass}, "code": {admin.code()}})
	if b := backupSet(e); !b.Enabled || b.Passphrase == "" {
		t.Fatalf("settings: %+v", b)
	}
	return e, admin, box
}

func auditCount(e *env, action string) int {
	e.t.Helper()
	l, err := e.st.AuditEntries(context.Background(), store.AuditFilter{Query: action})
	if err != nil {
		e.t.Fatal(err)
	}
	return len(l)
}

// A backup that runs out of time while the SFTP server is silent still
// records and reports its outcome.
func TestBackupTimeoutIsReported(t *testing.T) {
	e, _, box := backupEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		c, err := ln.Accept() // and not a word
		if err != nil {
			return
		}
		defer c.Close()
		cancel()
		<-t.Context().Done()
	}()
	b := backupSet(e)
	b.SFTP.Enabled, b.SFTP.Host, b.SFTP.User, b.SFTP.HostKey = true, "127.0.0.1", "u", "SHA256:x"
	b.SFTP.Port = ln.Addr().(*net.TCPAddr).Port
	b.SFTP.Password = e.st.SealSecret(sealSFTPPass, "pw")
	if err := e.st.SetSetting(t.Context(), settingBackup, b); err != nil {
		t.Fatal(err)
	}
	e.srv.runBackup(ctx, "test")
	b = backupSet(e)
	if b.LastOK || b.LastFile == "" || !strings.HasPrefix(b.LastCopy, "SFTP: ") || b.LastLocalAt.IsZero() || !b.LastOKAt.IsZero() {
		t.Fatalf("outcome not saved: %+v", b)
	}
	box.wait(t, "copy of the console backup failed")
	if auditCount(e, "backup.create") != 1 {
		t.Fatal("no audit entry")
	}
	// cancelled before anything was written
	e.srv.runBackup(ctx, "test")
	if b = backupSet(e); b.LastError == "" || b.LastFile == "" {
		t.Fatalf("outcome not saved: %+v", b)
	}
	box.wait(t, "The console backup failed")
	if auditCount(e, "backup.failed") != 1 {
		t.Fatal("no audit entry")
	}
}

// Settings that cannot be read are never replaced by the defaults.
func TestBackupSettingsUnreadable(t *testing.T) {
	e, admin, _ := backupEnv(t)
	ctx := t.Context()
	const broken = `{"hour": "two", "passphrase": "sealed"}`
	if _, err := e.st.Pool().Exec(ctx, `UPDATE settings SET value=$1::jsonb WHERE key='backup'`, broken); err != nil {
		t.Fatal(err)
	}
	if code, _ := admin.form("/settings/backup", url.Values{"hour": {"4"}, "keep": {"3"}}); code != http.StatusInternalServerError {
		t.Fatalf("save: %d", code)
	}
	if code, _ := admin.form("/settings/backup/test", nil); code != http.StatusInternalServerError {
		t.Fatalf("test: %d", code)
	}
	if code, _ := admin.get("/settings/backup"); code != http.StatusInternalServerError {
		t.Fatalf("page: %d", code)
	}
	e.srv.RunBackups(ctx)
	e.srv.runBackup(ctx, "test")
	var same bool
	if err := e.st.Pool().QueryRow(ctx, `SELECT value = $1::jsonb FROM settings WHERE key='backup'`, broken).Scan(&same); err != nil || !same {
		t.Fatalf("the settings were replaced (%v)", err)
	}
	if auditCount(e, "backup.failed") != 1 {
		t.Fatal("the failed run is not in the audit log")
	}
}

func TestOldBackupNotice(t *testing.T) {
	e, _, box := backupEnv(t)
	ctx := t.Context()
	notices := func(want int, when string) {
		t.Helper()
		e.srv.warnOldBackup(ctx, backupSet(e))
		if n := auditCount(e, "backup.old"); n != want {
			t.Fatalf("%s: %d notices, want %d", when, n, want)
		}
	}
	notices(0, "just switched on")
	e.clock = e.clock.Add(47 * time.Hour)
	notices(0, "within two days")
	e.clock = e.clock.Add(2 * time.Hour)
	notices(1, "never a backup")
	if m := box.wait(t, "no recent console backup"); !strings.Contains(m.body, "none has worked yet") {
		t.Fatalf("mail: %s", m.body)
	}
	e.clock = e.clock.Add(5 * time.Minute)
	notices(1, "the next tick")
	e.clock = e.clock.Add(24 * time.Hour)
	notices(2, "the next day")

	e.srv.runBackup(ctx, "test")
	e.clock = e.clock.Add(47 * time.Hour)
	notices(2, "after a good backup")
	// The copy fails: the backups on the server alone are not enough.
	b := backupSet(e)
	b.SFTP.Enabled, b.LastLocalAt = true, e.clock
	if err := e.st.SetSetting(ctx, settingBackup, b); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, settingBackupResult, b.BackupResult); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(2 * time.Hour)
	notices(3, "copy failing")
	b.SFTP.Enabled = false
	if err := e.st.SetSetting(ctx, settingBackup, b); err != nil {
		t.Fatal(err)
	}
	e.clock = e.clock.Add(25 * time.Hour)
	notices(3, "without the copy the local backup counts")
	// Switched off, and on again after a long time: two days again.
	b.Enabled = false
	_ = e.st.SetSetting(ctx, settingBackup, b)
	e.clock = e.clock.Add(100 * time.Hour)
	notices(3, "off")
	b.Enabled = true
	_ = e.st.SetSetting(ctx, settingBackup, b)
	notices(3, "on again")
	e.clock = e.clock.Add(49 * time.Hour)
	notices(4, "still none")
}

// Copies brought back from the SFTP folder hold the server id; they are
// listed and pruned by their time.
func TestLocalBackupNames(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	if err := os.MkdirAll(e.srv.backupDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	for i, n := range []string{"", "ffffffff-", "", "00000000-"} {
		if err := os.WriteFile(filepath.Join(e.srv.backupDir(), "passzit-backup-"+n+"2026120"+strconv.Itoa(i+1)+"-020000.pzb"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.pruneBackups("passzit-backup-20261203-020000.pzb", 2)
	l := e.srv.localBackups()
	if len(l) != 2 || l[0].Name != "passzit-backup-00000000-20261204-020000.pzb" || l[1].Name != "passzit-backup-20261203-020000.pzb" {
		t.Fatalf("kept %+v", l)
	}
	// a name from the future and one of another kind never push out the new one
	for _, n := range []string{"passzit-backup-20991231-020000.pzb", "passzit-backup-of-last-year.pzb"} {
		if err := os.WriteFile(filepath.Join(e.srv.backupDir(), n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	e.srv.pruneBackups("passzit-backup-20261203-020000.pzb", 1)
	l = e.srv.localBackups()
	if len(l) != 2 || e.srv.backupByName("passzit-backup-20261203-020000.pzb") == nil || e.srv.backupByName("passzit-backup-of-last-year.pzb") == nil {
		t.Fatalf("kept %+v", l)
	}
}

// The passphrase and the SFTP folder decide who can read a backup: they need
// a fresh code, and a second administrator when the four-eyes rule is on.
func TestBackupSecretsGuarded(t *testing.T) {
	e, admin, _ := backupEnv(t)
	ctx := t.Context()
	pass := backupSet(e).Passphrase
	form := func(code string, more ...string) url.Values {
		v := url.Values{"enabled": {"1"}, "hour": {"3"}, "keep": {"4"}, "code": {code}}
		for i := 0; i < len(more); i += 2 {
			v.Set(more[i], more[i+1])
		}
		return v
	}
	sftp := []string{"sftp_enabled", "1", "sftp_host", "nas.example.com", "sftp_user", "b", "sftp_password", "sftp-secret"}
	newPass := []string{"passphrase", "another passphrase 7", "passphrase2", "another passphrase 7"}
	for _, code := range []string{"", "000000"} {
		admin.form("/settings/backup", form(code, sftp...))
		admin.form("/settings/backup", form(code, newPass...))
	}
	if b := backupSet(e); b.SFTP.Enabled || b.SFTP.Host != "" || b.Passphrase != pass || b.Hour != 2 {
		t.Fatalf("changed without a code: %+v", b)
	}
	// the schedule alone needs none
	admin.form("/settings/backup", form(""))
	if b := backupSet(e); b.Hour != 3 || b.Keep != 4 || b.Passphrase != pass {
		t.Fatalf("schedule: %+v", b)
	}

	second := e.secondAdmin(admin)
	p := DefaultPolicy
	p.KDF, p.FourEyes = fastKDF, true
	if err := e.st.SetSetting(ctx, settingPolicy, p); err != nil {
		t.Fatal(err)
	}
	code := admin.code()
	admin.form("/settings/backup", form(code, append(append(sftp, newPass...), "enabled", "0", "keep", "1")...))
	if b := backupSet(e); b.SFTP.Enabled || b.Passphrase != pass {
		t.Fatal("changed without the second administrator")
	}
	list, err := e.st.Approvals(ctx)
	if err != nil || len(list) != 1 || list[0].Action != "settings.backup" {
		t.Fatalf("approvals %+v %v", list, err)
	}
	shown := fmt.Sprintf("%+v", list[0].Changes)
	if !strings.Contains(shown, "nas.example.com") || strings.Contains(shown, "secret") || strings.Contains(shown, "v1:") || !strings.Contains(shown, "Passphrase") ||
		!strings.Contains(shown, "{Label:Back up every day From:On To:Off}") || !strings.Contains(shown, "{Label:Keep the newest From:4 To:1}") {
		t.Fatalf("shown to the second administrator: %s", shown)
	}
	if plain, err := e.st.OpenSecret("approval.form", strings.Join(list[0].Form["sealed"], "")); err != nil || strings.Contains(plain, code) || !strings.Contains(plain, "nas.example.com") {
		t.Fatalf("stored form (with the code?): %v", err)
	}
	// a backup that runs meanwhile does not make the request stale
	e.srv.runBackup(ctx, "test")
	second.form(fmt.Sprintf("/approvals/%d/approve", list[0].ID), nil)
	b := backupSet(e)
	if !b.SFTP.Enabled || b.SFTP.Host != "nas.example.com" || b.Passphrase == pass {
		l, _ := e.st.Approvals(ctx)
		t.Fatalf("after the approval: %+v (%+v)", b, l[0])
	}
}

// secondAdmin adds another administrator.
func (e *env) secondAdmin(admin *client) *client {
	e.t.Helper()
	_, page := admin.form("/users/invite", url.Values{"email": {"second@example.com"}, "role": {"admin"}})
	i := strings.Index(page, "/invite/")
	if i < 0 {
		e.t.Fatal("no invitation")
	}
	tok := page[i+8:]
	tok = tok[:strings.IndexAny(tok, "<\"")]
	c := e.client()
	body := c.newAccount("second@example.com", "Second-Master-Password-1")
	body["invite"] = tok
	c.must("POST", "/api/invite", body, nil)
	c.enroll()
	return c
}
