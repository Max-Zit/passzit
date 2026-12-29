package web

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/max-zit/passzit/internal/netacl"
	"github.com/max-zit/passzit/internal/store"
)

type networkData struct {
	N           NetworkSettings
	MgmtText    string
	ProxyText   string
	RunningMgmt string
	Restart     bool
	Override    bool
	Failed      string
	ClientIP    string
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	n, err := s.Network(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.showNetwork(w, r, http.StatusOK, n, "")
}

func (s *Server) showNetwork(w http.ResponseWriter, r *http.Request, status int, n NetworkSettings, errMsg string) {
	d := &networkData{N: n, MgmtText: strings.Join(n.MgmtAllowed, "\n"), ProxyText: strings.Join(n.TrustedProxies, "\n"), RunningMgmt: s.RunningMgmt, ClientIP: clientIP(r), Override: s.ListenOverride}
	if st := s.listening.Load(); st != nil {
		d.RunningMgmt = strings.Join(st.now, ", ")
		if n.MgmtListen == st.failed {
			d.Failed = st.failed
		}
	}
	d.Restart = d.Failed == "" && s.RunningMgmt != "" && !s.ListenOverride && n.MgmtListen != s.RunningMgmt
	p := &Page{Title: "Network and access", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "network", p)
}

func (s *Server) handleNetworkSave(w http.ResponseWriter, r *http.Request) {
	n := NetworkSettings{MgmtListen: strings.TrimSpace(r.PostFormValue("mgmt_listen")), MgmtAllowed: netacl.Split(r.PostFormValue("mgmt_allowed")),
		PublicURL: strings.TrimRight(strings.TrimSpace(r.PostFormValue("public_url")), "/"), TrustedProxies: netacl.Split(r.PostFormValue("trusted_proxies"))}
	if err := n.Validate(); err != nil {
		s.showNetwork(w, r, http.StatusBadRequest, n, err.Error())
		return
	}
	// Refuse settings that would lock out the administrator who saves them:
	// the own address as the new proxy list sees it must stay allowed.
	mg, _ := netacl.Parse(n.MgmtAllowed)
	px, _ := netacl.Parse(n.TrustedProxies)
	probe := netacl.NewManagement(mg)
	peer, ok := netacl.AddrOf(r.RemoteAddr)
	if ok {
		a, proxied := netacl.ClientAddr(peer, r.Header.Values("X-Forwarded-For"), px)
		ok = probe.AllowsClient(a, proxied)
	}
	if !ok {
		s.showNetwork(w, r, http.StatusBadRequest, n, "Your own address would not be allowed any more. Add it to the list.")
		return
	}
	old, err := s.Network(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	// A new address the server does not have would leave it without a console
	// after the next restart.
	if n.MgmtListen != old.MgmtListen && !canListen(r.Context(), n.MgmtListen, s.runningAddrs()) {
		s.showNetwork(w, r, http.StatusBadRequest, n, "The console cannot listen on this address: it is not an address of this server, or another program uses the port.")
		return
	}
	if s.holdForApproval(w, r, approval{"settings.network", "change the network and access settings", "/settings/network", approvalState(old), settingChanges(old, n)}) {
		return
	}
	if err := s.SaveNetwork(r.Context(), n); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.network", "settings", "console %s, allowed %s, public address %q, trusted proxies %s", n.MgmtListen, strings.Join(n.MgmtAllowed, ", "), n.PublicURL, orDefault(strings.Join(n.TrustedProxies, ", "), "none"))
	msg := "Saved."
	if s.RunningMgmt != "" && !s.ListenOverride && n.MgmtListen != s.RunningMgmt {
		msg = "Saved. Restart the PassZit service to use the new port."
	}
	s.redirect(w, r, "/settings/network", msg)
}

type securityData struct {
	X      SecuritySettings
	Blocks []store.Block
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	s.showSecurity(w, r, http.StatusOK, s.security(r.Context()), "")
}

func (s *Server) showSecurity(w http.ResponseWriter, r *http.Request, status int, x SecuritySettings, errMsg string) {
	blocks, err := s.store.Blocks(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "Sign-in and security", Nav: "settings", Data: &securityData{X: x, Blocks: blocks}}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "security", p)
}

func formInt(r *http.Request, k string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue(k)))
	return n
}

func (s *Server) handleSecuritySave(w http.ResponseWriter, r *http.Request) {
	x := SecuritySettings{SessionHours: formInt(r, "session_hours"), IdleMinutes: formInt(r, "idle_minutes"), MaxAttempts: formInt(r, "max_attempts"),
		WindowMinutes: formInt(r, "window_minutes"), BlockMinutes: formInt(r, "block_minutes"), InviteDays: formInt(r, "invite_days"), ExtDays: formInt(r, "ext_days"), ExtIdleDays: formInt(r, "ext_idle_days"),
		TrustedAPIClients: strings.Fields(r.PostFormValue("trusted_api_clients"))}
	if err := x.Validate(); err != nil {
		s.showSecurity(w, r, http.StatusBadRequest, x, err.Error())
		return
	}
	x.TrustedAPIClients, _ = parseTrustedAPIClients(x.TrustedAPIClients)
	old := s.security(r.Context())
	if s.holdForApproval(w, r, approval{"settings.security", "change the sign-in and security settings", "/settings/security", approvalState(old), settingChanges(old, x)}) {
		return
	}
	if err := s.store.SetSetting(r.Context(), settingSecurity, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.security", "settings", "sessions %dh, idle %dmin; block after %d failures in %dmin for %dmin; invitations %d days; trusted API clients %s",
		x.SessionHours, x.IdleMinutes, x.MaxAttempts, x.WindowMinutes, x.BlockMinutes, x.InviteDays, orDefault(strings.Join(x.TrustedAPIClients, ", "), "none"))
	s.redirect(w, r, "/settings/security", "Saved.")
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.PostFormValue("ip"))
	// blocks are per address, IPv6 per /64 (an address finds its /64)
	if _, ok := netacl.AddrOf(ip); ok {
		ip = guardKey(ip)
	} else if p, err := netip.ParsePrefix(ip); err == nil && p.Addr().Is6() && p.Bits() == 64 {
		ip = p.Masked().String()
	} else if ip != "all" {
		s.showSecurity(w, r, http.StatusBadRequest, s.security(r.Context()), "Not an IP address.")
		return
	}
	if _, err := s.store.Unblock(r.Context(), ip); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "login.unblock", "ip:"+ip, "sign-in block lifted")
	s.redirect(w, r, "/settings/security", "Block lifted.")
}

type auditData struct {
	Entries []store.AuditEntry
	Check   store.AuditCheck
	Q       string
	Next    int64
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.FormValue("before"), 10, 64)
	q := strings.TrimSpace(r.FormValue("q"))
	if len(q) > 200 {
		q = strings.ToValidUTF8(q[:200], "") // not half a character
	}
	list, err := s.store.AuditEntries(r.Context(), store.AuditFilter{Query: q, Before: before, Limit: 100})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	check, err := s.store.VerifyAudit(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &auditData{Entries: list, Check: check, Q: q}
	if len(list) == 100 {
		d.Next = list[len(list)-1].ID
	}
	s.render(w, r, http.StatusOK, "audit", &Page{Title: "Audit log", Nav: "audit", Data: d})
}

// ---- vault policy

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	s.showPolicy(w, r, http.StatusOK, s.policy(r.Context()), "")
}

func (s *Server) showPolicy(w http.ResponseWriter, r *http.Request, status int, p Policy, errMsg string) {
	pg := &Page{Title: "Vault policy", Nav: "settings", Data: p}
	if errMsg != "" {
		pg.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "policy", pg)
}

func (s *Server) handlePolicySave(w http.ResponseWriter, r *http.Request) {
	p := Policy{LockMinutes: formInt(r, "lock_minutes"), ClipboardSeconds: formInt(r, "clipboard_seconds"),
		MinPasswordLength: formInt(r, "min_password_length"), TrashDays: formInt(r, "trash_days"),
		MaxFileMB: formInt(r, "max_file_mb"), StorageMB: formInt(r, "storage_mb"), BreachCheck: r.PostFormValue("breach_check") == "1",
		SharedAdminsOnly: r.PostFormValue("shared_admins_only") == "1", NoExport: r.PostFormValue("no_export") == "1",
		NoSends: r.PostFormValue("no_sends") == "1", FourEyes: r.PostFormValue("four_eyes") == "1", HistoryCount: formInt(r, "history_count"), ItemsMB: formInt(r, "items_mb")}
	if p.ItemsMB == 0 { // a page opened before the update
		p.ItemsMB = s.policy(r.Context()).ItemsMB
	}
	p.KDF.Alg = "argon2id"
	p.KDF.M, p.KDF.T, p.KDF.P = formInt(r, "kdf_m")*1024, formInt(r, "kdf_t"), formInt(r, "kdf_p")
	if err := p.Validate(); err != nil {
		s.showPolicy(w, r, http.StatusBadRequest, p, err.Error())
		return
	}
	old, summary := s.policy(r.Context()), "change the vault policy"
	if old.FourEyes && !p.FourEyes {
		summary = "switch the four-eyes principle off (vault policy)"
	}
	if s.holdForApproval(w, r, approval{"settings.policy", summary, "/settings/policy", approvalState(old), settingChanges(old, p)}) {
		return
	}
	// the history behind the answers for unknown sign-in addresses: the
	// settings before the change first, then the change with its time
	if err := s.store.NoteKDFPolicy(r.Context(), s.policy(r.Context()).KDF); err != nil {
		s.log.Warn("key derivation history", "err", err)
	}
	if err := s.store.SetSetting(r.Context(), settingPolicy, p); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.store.NoteKDFPolicy(r.Context(), p.KDF); err != nil {
		s.log.Warn("key derivation history", "err", err)
	}
	s.audit(r, "settings.policy", "settings", "lock %dmin, clipboard %ds, argon2id m=%dMiB t=%d p=%d, min length %d, trash %d days, files %dMB / %dMB per user, items %dMB per user, breach check %v, shared vaults only by admins %v, no export %v, no secret links %v, four eyes %v, password history %d",
		p.LockMinutes, p.ClipboardSeconds, p.KDF.M/1024, p.KDF.T, p.KDF.P, p.MinPasswordLength, p.TrashDays, p.MaxFileMB, p.StorageMB, p.ItemsMB, p.BreachCheck, p.SharedAdminsOnly, p.NoExport, p.NoSends, p.FourEyes, p.HistoryCount)
	s.redirect(w, r, "/settings/policy", "Saved.")
}
