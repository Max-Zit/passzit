package web

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/passzit/internal/helper"
	"github.com/max-zit/passzit/internal/update"
)

// TestUpdateCheckAtStart: the release source is read at most every six
// hours — a restart within six hours of the last check does not read it
// (and keeps the release that check found), a restart after six hours
// does; automatic installation in the chosen hour still works.
func TestUpdateCheckAtStart(t *testing.T) {
	var reads atomic.Int32
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		http.NotFound(w, r)
	}))
	defer src.Close()
	t.Setenv("PASSZIT_UPDATE_SOURCE", src.URL)
	e := newEnv(t)
	ctx := context.Background()
	start := e.clock
	restart := func() *Server {
		t.Helper()
		s, err := New(ctx, e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		s.SetClock(func() time.Time { return e.clock })
		s.Version = "0.9.8"
		return s
	}

	// the first start ever: checks at once
	s := restart()
	if wait := s.startUpdates(ctx); reads.Load() == 0 || wait != updateCheckEvery {
		t.Fatalf("first start: %d reads, next check in %v", reads.Load(), wait)
	}
	// the check found a release (the stored state is what a restart sees)
	if err := e.st.SetSetting(ctx, settingUpdateCheck, savedUpdateCheck{Checked: start, Latest: &update.Manifest{Product: "passzit", Version: "0.9.9"}}); err != nil {
		t.Fatal(err)
	}
	n := reads.Load()

	// a restart two hours later: no read, the release is still known, the
	// next check comes four hours later
	e.clock = start.Add(2 * time.Hour)
	s = restart()
	if wait := s.startUpdates(ctx); reads.Load() != n || wait != 4*time.Hour {
		t.Fatalf("restart after 2 h: %d new reads, next check in %v", reads.Load()-n, wait)
	}
	if v := s.availableRelease(); v != "0.9.9" {
		t.Fatalf("after the restart the console forgot the newer release: %q", v)
	}
	// a restart six hours after the check: reads the source again
	e.clock = start.Add(6*time.Hour + time.Minute)
	s = restart()
	if wait := s.startUpdates(ctx); reads.Load() != n+1 || wait != updateCheckEvery {
		t.Fatalf("restart after 6 h: %d new reads, next check in %v", reads.Load()-n, wait)
	}
	var saved savedUpdateCheck
	if err := e.st.GetSetting(ctx, settingUpdateCheck, &saved); err != nil || !saved.Checked.Equal(e.clock) || saved.Err == "" {
		t.Fatalf("the check was not stored: %+v %v", saved, err)
	}
	// a failed check keeps the release found before
	if saved.Latest == nil || saved.Latest.Version != "0.9.9" {
		t.Fatalf("a failed check dropped the known release: %+v", saved.Latest)
	}

	// automatic installation in the chosen hour
	s.DataDir = t.TempDir()
	s.HelperAvailable = func() bool { return true }
	if err := e.st.SetSetting(ctx, settingUpdates, UpdateSettings{Auto: true, Hour: (e.clock.Hour() + 1) % 24}); err != nil {
		t.Fatal(err)
	}
	s.autoInstall(ctx)
	if helper.Pending(s.DataDir) {
		t.Fatal("installed outside the chosen hour")
	}
	if err := e.st.SetSetting(ctx, settingUpdates, UpdateSettings{Auto: true, Hour: e.clock.Hour()}); err != nil {
		t.Fatal(err)
	}
	s.autoInstall(ctx)
	if !helper.Pending(s.DataDir) {
		t.Fatal("the automatic installation in the chosen hour did not start")
	}
}

func TestNextUpdateCheck(t *testing.T) {
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		last time.Time
		due  bool
		wait time.Duration
	}{
		{time.Time{}, true, 6 * time.Hour},
		{now.Add(-time.Hour), false, 5 * time.Hour},
		{now.Add(-6 * time.Hour), true, 6 * time.Hour},
		{now.Add(-30 * time.Hour), true, 6 * time.Hour},
		{now.Add(time.Hour), true, 6 * time.Hour}, // the clock went back
	} {
		if due, wait := nextUpdateCheck(c.last, now); due != c.due || wait != c.wait {
			t.Errorf("last %v: %v %v", c.last, due, wait)
		}
	}
}
