package web

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/helper"
	"github.com/max-zit/passzit/internal/update"
)

// The parts of the server's own system the console manages through the
// root helper (Linux packages): the time zone, the appliance's network, a
// restart for new ports, and new PassZit versions.

// helperOK reports whether this installation has the root helper.
func (s *Server) helperOK() bool {
	if s.HelperAvailable != nil {
		return s.HelperAvailable()
	}
	return helper.Available()
}

// submit hands a request to the root helper.
func (s *Server) submit(r *http.Request, req helper.Request) error {
	if !s.helperOK() || s.DataDir == "" {
		return uiMsg("This installation has no PassZit helper (it comes with the Linux packages). Change it on the server itself.")
	}
	if helper.Pending(s.DataDir) {
		return uiMsg("The server is still busy with the previous request. Try again in a minute.")
	}
	req.RequestedBy = userFrom(r).Email
	return helper.Submit(s.DataDir, req)
}

// lastHelperResult is the result of the last request, if any.
func (s *Server) lastHelperResult() *helper.Result {
	if s.DataDir == "" {
		return nil
	}
	res, err := helper.ReadResult(s.DataDir)
	if err != nil {
		return nil
	}
	return res
}

// ---- time zone

// timeZones lists the zone names of the system (zone1970.tab), else a few.
func timeZones() []string {
	f, err := os.Open("/usr/share/zoneinfo/zone1970.tab")
	if err != nil {
		return []string{"UTC", "Europe/Belgrade", "Europe/Berlin", "Europe/London", "America/New_York"}
	}
	defer f.Close()
	set := map[string]bool{"UTC": true}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "#") {
			continue
		}
		if p := strings.Split(l, "\t"); len(p) >= 3 && helper.ValidTimeZone(p[2]) == nil {
			set[p[2]] = true
		}
	}
	out := make([]string, 0, len(set))
	for z := range set {
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleTimeZone(w http.ResponseWriter, r *http.Request) {
	z := strings.TrimSpace(r.PostFormValue("timezone"))
	if err := helper.ValidTimeZone(z); err != nil {
		s.redirectErr(w, r, "/settings/version", "Choose a time zone from the list.")
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionTimeZone, TimeZone: z}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "settings.timezone", "settings", "time zone of the server set to %s", z)
	s.redirect(w, r, "/settings/version", "The time zone is being set; the console restarts and is back in a few seconds.")
}

// ---- restart (new ports)

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.submit(r, helper.Request{Action: helper.ActionRestart}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "server.restart", "settings", "console restarted from the console (listen address %s)", strings.Join(s.runningAddrs(), ", "))
	s.redirect(w, r, "/settings/version", "The console restarts and is back in a few seconds; if you changed its port, open it on the new port.")
}

// ---- network of the appliance

// serverNetwork is the current network of the server (for the page).
type serverNetwork struct {
	Appliance bool
	Interface string
	Addresses []string
	Hostname  string
	Config    helper.NetworkConfig
	Saved     bool // PassZit's network file exists
}

func readServerNetwork() serverNetwork {
	n := serverNetwork{Appliance: helper.IsAppliance("")}
	n.Hostname, _ = os.Hostname()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				if n.Interface == "" {
					n.Interface = i.Name
				}
				n.Addresses = append(n.Addresses, ipn.String())
			}
		}
	}
	n.Config.DHCP = true
	if b, err := os.ReadFile(helper.NetworkFile); err == nil {
		n.Saved = true
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch k {
			case "Address":
				n.Config.DHCP, n.Config.Address = false, v
			case "Gateway":
				n.Config.Gateway = v
			case "DNS":
				n.Config.DNS = append(n.Config.DNS, v)
			}
		}
	}
	n.Config.Hostname = n.Hostname
	return n
}

func (s *Server) handleServerNetwork(w http.ResponseWriter, r *http.Request) {
	if !helper.IsAppliance("") {
		s.redirectErr(w, r, "/settings/version", "The network of this server is managed by its operating system; it can be changed here only on the PassZit appliance.")
		return
	}
	c := helper.NetworkConfig{DHCP: r.PostFormValue("ipmode") == "dhcp", Hostname: strings.TrimSpace(r.PostFormValue("hostname"))}
	if !c.DHCP {
		c.Address = strings.TrimSpace(r.PostFormValue("address"))
		c.Gateway = strings.TrimSpace(r.PostFormValue("gateway"))
		for _, d := range strings.FieldsFunc(r.PostFormValue("dns"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			c.DNS = append(c.DNS, strings.TrimSpace(d))
		}
	}
	if err := c.Validate(); err != nil {
		s.redirectErr(w, r, "/settings/version", sentence(err.Error()))
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionNetwork, Network: &c}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	what := "DHCP"
	if !c.DHCP {
		what = c.Address + " via " + c.Gateway + ", DNS " + strings.Join(c.DNS, " ")
	}
	s.audit(r, "settings.server-network", "settings", "server network: %s, name %s", what, c.Hostname)
	s.redirect(w, r, "/settings/version", "The network settings are being applied. If the address changed, open the console on the new address; settings that cut the server off are undone after 30 seconds.")
}

// sentence makes a helper message ("enter …") a sentence for the page.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// ---- PassZit updates

const settingUpdates = "server_updates"

// UpdateSettings: automatic installation of new versions.
type UpdateSettings struct {
	Auto bool `json:"auto"`
	Hour int  `json:"hour"` // server time, 0–23
	// Channel is update.ChannelStable (default) or update.ChannelTesting.
	Channel string `json:"channel,omitempty"`
}

// updateState is the last check for a new version.
type updateState struct {
	mu      sync.Mutex
	checked time.Time
	latest  *update.Manifest
	// channel latest was found in: after a switch to another channel a
	// release of the old one is no longer offered.
	channel string
	err     string
}

// channelOf is the channel of the settings (stable unless testing).
func channelOf(u UpdateSettings) string {
	if u.Channel == update.ChannelTesting {
		return update.ChannelTesting
	}
	return update.ChannelStable
}

// latestRelease is the release of the last check when it was found in the
// channel now set, else nil.
func (s *Server) latestRelease(ctx context.Context) *update.Manifest {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	if s.upd.latest == nil || channelOf(UpdateSettings{Channel: s.upd.channel}) != channelOf(u) {
		return nil
	}
	return s.upd.latest
}

func (s *Server) updateSource() string {
	if v := os.Getenv("PASSZIT_UPDATE_SOURCE"); v != "" {
		return v
	}
	return update.DefaultSource
}

// updateCheckEvery is how often the server looks for a new release.
const updateCheckEvery = 6 * time.Hour

// settingUpdateCheck keeps the last check (time, the release found, the
// error) across restarts, so a restart neither forgets a newer release nor
// reads the release source again before six hours have passed.
const settingUpdateCheck = "server_update_check"

type savedUpdateCheck struct {
	Checked time.Time        `json:"checked"`
	Latest  *update.Manifest `json:"latest,omitempty"`
	// Channel of Latest ("" before 0.9.11: stable).
	Channel string `json:"channel,omitempty"`
	Err     string `json:"err,omitempty"`
}

// CheckUpdate looks for a newer signed release.
func (s *Server) CheckUpdate(ctx context.Context) {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	ch := channelOf(u)
	m, err := update.Latest(ctx, &http.Client{Timeout: 30 * time.Second}, s.updateSource(), ch)
	s.upd.mu.Lock()
	s.upd.checked = s.now()
	if err != nil {
		s.upd.err = err.Error()
		// A failed check keeps the release found before, but only one of
		// the channel now set (a candidate must not stay after a switch
		// to stable).
		if channelOf(UpdateSettings{Channel: s.upd.channel}) != ch {
			s.upd.latest = nil
		}
	} else {
		s.upd.err, s.upd.latest = "", m
	}
	s.upd.channel = ch
	saved := savedUpdateCheck{Checked: s.upd.checked, Latest: s.upd.latest, Channel: ch, Err: s.upd.err}
	s.upd.mu.Unlock()
	if err := s.store.SetSetting(ctx, settingUpdateCheck, saved); err != nil {
		s.log.Warn("saving the update check", "err", err)
	}
}

// startUpdates restores the last check and checks now only when it is six
// hours old (or there was none); it returns the wait until the next check.
func (s *Server) startUpdates(ctx context.Context) time.Duration {
	var saved savedUpdateCheck
	if err := s.store.GetSetting(ctx, settingUpdateCheck, &saved); err == nil && !saved.Checked.IsZero() {
		if saved.Channel == "" {
			saved.Channel = update.ChannelStable
		}
		s.upd.mu.Lock()
		s.upd.checked, s.upd.latest, s.upd.channel, s.upd.err = saved.Checked, saved.Latest, saved.Channel, saved.Err
		s.upd.mu.Unlock()
	}
	due, wait := nextUpdateCheck(saved.Checked, s.now())
	if due {
		s.CheckUpdate(ctx)
	}
	return wait
}

// nextUpdateCheck says whether a check is due now and how long to wait for
// the next one, given the last check (zero: none).
func nextUpdateCheck(last, now time.Time) (bool, time.Duration) {
	if last.IsZero() {
		return true, updateCheckEvery
	}
	since := now.Sub(last)
	if since >= updateCheckEvery || since < 0 { // six hours old, or the clock went back
		return true, updateCheckEvery
	}
	return false, updateCheckEvery - since
}

// RunUpdates checks for new versions every six hours (after a restart, six
// hours after the last check) and installs them in the chosen hour when
// automatic updates are on.
func (s *Server) RunUpdates(ctx context.Context) {
	t := time.NewTimer(s.startUpdates(ctx))
	defer t.Stop()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.CheckUpdate(ctx)
			t.Reset(updateCheckEvery)
		case <-hourly.C:
			s.autoInstall(ctx)
		}
	}
}

// autoInstall hands a newer release to the helper when automatic updates
// are on and the chosen hour has come (called every hour).
func (s *Server) autoInstall(ctx context.Context) {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	latest := s.latestRelease(ctx)
	if !u.Auto || latest == nil || s.now().Hour() != u.Hour || !update.Newer(latest.Version, s.Version) || !s.helperOK() || helper.Pending(s.DataDir) {
		return
	}
	// A version whose installation failed (and was rolled back) is not
	// tried again every day: each try restarts the console and puts the
	// database back. An administrator installs it by hand, or a newer
	// version comes.
	if s.failedUpdate(ctx) == latest.Version {
		return
	}
	if err := helper.Submit(s.DataDir, helper.Request{Action: helper.ActionUpdate, Version: latest.Version, Channel: channelOf(u), RequestedBy: "automatic"}); err == nil {
		_ = s.store.Audit(ctx, "-", "local", "server.update", "settings", "automatic installation of PassZit "+latest.Version+" started")
	}
}

// settingUpdateFailed is the version whose last installation failed.
const settingUpdateFailed = "server_update_failed"

// failedUpdate is the version whose last installation failed or was rolled
// back ("" when none). The helper's result file is replaced by its next
// request of any kind, so the version is also kept in the database.
func (s *Server) failedUpdate(ctx context.Context) string {
	var v string
	_ = s.store.GetSetting(ctx, settingUpdateFailed, &v)
	res := s.lastHelperResult()
	if res == nil || res.Action != helper.ActionUpdate || res.Version == "" {
		return v
	}
	now := v
	switch res.Status {
	case "failed", "rolled-back":
		now = res.Version
	case "done":
		now = ""
	}
	if now != v {
		if err := s.store.SetSetting(ctx, settingUpdateFailed, now); err != nil {
			s.log.Warn("saving the failed update", "err", err)
		}
	}
	return now
}

type versionData struct {
	Version    string
	Latest     *update.Manifest
	Newer      bool
	Checked    time.Time
	CheckErr   string
	S          UpdateSettings
	Hours      []int
	HelperOK   bool
	Pending    bool
	Last       *helper.Result
	Source     string
	Unofficial bool
	Container  bool
	TrueNAS    bool
	// AutoPaused is a version automatic installation skips: its last
	// installation failed.
	AutoPaused string
	Zones      []string
	Zone       string
	Net        serverNetwork
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	d := &versionData{Version: s.Version, HelperOK: s.helperOK(), Source: s.updateSource()}
	if d.HelperOK {
		d.Zones, d.Zone, d.Net = timeZones(), helper.SystemTimeZone(""), readServerNetwork()
	}
	d.Unofficial = d.Source != update.DefaultSource
	d.Container, d.TrueNAS = s.Container, s.TrueNAS
	_ = s.store.GetSetting(r.Context(), settingUpdates, &d.S)
	for h := 0; h < 24; h++ {
		d.Hours = append(d.Hours, h)
	}
	d.Latest = s.latestRelease(r.Context())
	s.upd.mu.Lock()
	d.Checked, d.CheckErr = s.upd.checked, s.upd.err
	s.upd.mu.Unlock()
	d.Newer = d.Latest != nil && update.Newer(d.Latest.Version, s.Version)
	if d.Newer && d.HelperOK && d.S.Auto && s.failedUpdate(r.Context()) == d.Latest.Version {
		d.AutoPaused = d.Latest.Version
	}
	if s.DataDir != "" {
		d.Pending = helper.Pending(s.DataDir)
	}
	if res := s.lastHelperResult(); res != nil && res.Action == helper.ActionUpdate {
		d.Last = res
	}
	s.render(w, r, http.StatusOK, "version", &Page{Title: "Updates and server", Nav: "settings", Data: d})
}

func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	s.CheckUpdate(r.Context())
	s.upd.mu.Lock()
	err := s.upd.err
	s.upd.mu.Unlock()
	if err != "" {
		s.redirectErr(w, r, "/settings/version", translate(s.lang(r, userFrom(r)), "The check for a new version failed: %s", err))
		return
	}
	s.redirect(w, r, "/settings/version", "Checked.")
}

func (s *Server) handleVersionInstall(w http.ResponseWriter, r *http.Request) {
	latest := s.latestRelease(r.Context())
	var u UpdateSettings
	_ = s.store.GetSetting(r.Context(), settingUpdates, &u)
	v := r.PostFormValue("version")
	if latest == nil || latest.Version != v || !update.Newer(v, s.Version) {
		s.redirectErr(w, r, "/settings/version", "There is no newer version to install.")
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionUpdate, Version: v, Channel: channelOf(u)}); err != nil {
		s.redirectErr(w, r, "/settings/version", err.Error())
		return
	}
	s.audit(r, "server.update", "settings", "installation of PassZit %s started (running %s)", v, s.Version)
	s.redirect(w, r, "/settings/version", "The installation has started. The console restarts in a minute or two; reload this page then.")
}

func (s *Server) handleVersionSettings(w http.ResponseWriter, r *http.Request) {
	u := UpdateSettings{Auto: r.PostFormValue("auto") == "1", Channel: update.ChannelStable}
	if r.PostFormValue("channel") == update.ChannelTesting {
		u.Channel = update.ChannelTesting
	}
	u.Hour, _ = strconv.Atoi(r.PostFormValue("hour"))
	if u.Hour < 0 || u.Hour > 23 {
		u.Hour = 3
	}
	if err := s.store.SetSetting(r.Context(), settingUpdates, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.server-updates", "settings", "automatic PassZit updates: %v at %02d:00, channel %s", u.Auto, u.Hour, u.Channel)
	go s.CheckUpdate(context.WithoutCancel(r.Context()))
	s.redirect(w, r, "/settings/version", "Saved.")
}
