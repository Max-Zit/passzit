package web

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/passzit/internal/helper"
	"github.com/max-zit/passzit/internal/update"
)

// TestAutoInstallSkipsFailedVersion: after an installation that was rolled
// back, automatic installation does not try the same version again every
// day (even when a later helper request replaced the result file); the
// Updates page says so; a newer version, or a successful installation,
// ends the pause.
func TestAutoInstallSkipsFailedVersion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	s := e.srv
	s.Version = "0.9.8"
	s.DataDir = t.TempDir()
	s.HelperAvailable = func() bool { return true }
	s.upd.latest, s.upd.channel = &update.Manifest{Product: "passzit", Version: "0.9.9"}, update.ChannelStable
	if err := e.st.SetSetting(ctx, settingUpdates, UpdateSettings{Auto: true, Hour: e.clock.Hour()}); err != nil {
		t.Fatal(err)
	}
	result := func(r helper.Result) {
		t.Helper()
		b, _ := json.Marshal(r)
		_ = os.MkdirAll(filepath.Join(s.DataDir, "helper"), 0o750)
		if err := os.WriteFile(filepath.Join(s.DataDir, "helper", helper.ResultFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// a download that did not work changed nothing: tried again
	result(helper.Result{Action: helper.ActionUpdate, Status: "not-started", Version: "0.9.9"})
	if v := s.failedUpdate(ctx); v != "" {
		t.Fatalf("a download that failed counts as a failed version: %q", v)
	}
	result(helper.Result{Action: helper.ActionUpdate, Status: "rolled-back", Version: "0.9.9"})
	s.autoInstall(ctx)
	if helper.Pending(s.DataDir) {
		t.Fatal("tried the rolled-back version again")
	}
	admin := e.setupAdmin()
	if _, page := admin.get("/settings/version"); !strings.Contains(page, "Automatic installation skips 0.9.9") || !strings.Contains(page, "Install 0.9.9") {
		t.Fatal("the Updates page does not say that automatic installation skips 0.9.9, or offers no Install")
	}
	// another request (time zone) replaced the result: still skipped
	result(helper.Result{Action: helper.ActionTimeZone, Status: "done"})
	s.autoInstall(ctx)
	if helper.Pending(s.DataDir) {
		t.Fatal("tried the rolled-back version again after another helper request")
	}
	// a newer version is installed automatically
	s.upd.latest = &update.Manifest{Product: "passzit", Version: "0.9.10"}
	s.autoInstall(ctx)
	if !helper.Pending(s.DataDir) {
		t.Fatal("a newer version was not installed")
	}
	_ = os.Remove(filepath.Join(s.DataDir, "helper", helper.RequestFile))
	// a successful installation (by hand) ends the pause
	s.upd.latest = &update.Manifest{Product: "passzit", Version: "0.9.9"}
	result(helper.Result{Action: helper.ActionUpdate, Status: "done", Version: "0.9.9"})
	s.autoInstall(ctx)
	if !helper.Pending(s.DataDir) {
		t.Fatal("still paused after a successful installation")
	}
}

// TestChannelSwitchDropsCandidate: after switching from testing to stable,
// a release candidate found before is neither offered nor installed, even
// when the next check fails.
func TestChannelSwitchDropsCandidate(t *testing.T) {
	src := httptest.NewServer(http.NotFoundHandler())
	defer src.Close()
	t.Setenv("PASSZIT_UPDATE_SOURCE", src.URL)
	e := newEnv(t)
	ctx := context.Background()
	s := e.srv
	s.Version = "0.9.8"
	s.DataDir = t.TempDir()
	s.HelperAvailable = func() bool { return true }
	set := func(ch string) {
		t.Helper()
		if err := e.st.SetSetting(ctx, settingUpdates, UpdateSettings{Auto: true, Hour: e.clock.Hour(), Channel: ch}); err != nil {
			t.Fatal(err)
		}
	}
	set(update.ChannelTesting)
	s.upd.latest, s.upd.channel = &update.Manifest{Product: "passzit", Version: "1.0.0"}, update.ChannelTesting
	if s.latestRelease(ctx) == nil {
		t.Fatal("the candidate is not offered on the testing channel")
	}
	set(update.ChannelStable)
	if s.latestRelease(ctx) != nil {
		t.Fatal("the candidate is still offered right after the switch")
	}
	s.CheckUpdate(ctx) // fails: the source has nothing
	s.upd.mu.Lock()
	latest := s.upd.latest
	s.upd.mu.Unlock()
	if latest != nil {
		t.Fatalf("a failed check after the switch kept the candidate %s", latest.Version)
	}
	s.autoInstall(ctx)
	if helper.Pending(s.DataDir) {
		t.Fatal("installed the candidate on the stable channel")
	}
	// a failed check on the same channel keeps what it found
	set(update.ChannelTesting)
	s.upd.latest, s.upd.channel = &update.Manifest{Product: "passzit", Version: "1.0.0"}, update.ChannelTesting
	s.CheckUpdate(ctx)
	if s.latestRelease(ctx) == nil {
		t.Fatal("a failed check dropped the release of the same channel")
	}
}

// TestTrueNASUpdateText: the TrueNAS app says to update in TrueNAS, not
// with docker compose.
func TestTrueNASUpdateText(t *testing.T) {
	e := newEnv(t)
	e.srv.Version = "0.9.8"
	e.srv.Container, e.srv.TrueNAS = true, true
	e.srv.HelperAvailable = func() bool { return false }
	e.srv.upd.latest = &update.Manifest{Product: "passzit", Version: "0.9.9"}
	admin := e.setupAdmin()
	if _, page := admin.get("/users"); !strings.Contains(page, "Update the app in TrueNAS: Apps → Update.") || strings.Contains(page, "Pull the new image.") {
		t.Fatal("the notice of the TrueNAS app does not point to TrueNAS")
	}
	_, page := admin.get("/settings/version")
	if !strings.Contains(page, "TrueNAS app") || !strings.Contains(page, "update it in TrueNAS under Apps → Update") || strings.Contains(page, "docker compose pull") {
		t.Fatal("the Updates page of the TrueNAS app shows the compose commands")
	}
	e.srv.TrueNAS = false
	if _, page := admin.get("/settings/version"); !strings.Contains(page, "docker compose pull") {
		t.Fatal("the Docker container lost its compose commands")
	}
}
