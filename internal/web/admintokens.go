package web

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/passzit/internal/auth"
	"github.com/max-zit/passzit/internal/store"
)

// Admin API tokens (Settings → Admin API): an administrator makes them with
// a fresh authenticator code; the token is shown once.

// apiTokenDays are the lifetimes an administrator can choose.
var apiTokenDays = []int{30, 90, 180, 365}

const maxAPITokenAddrs = 20

type apiTokensData struct {
	List     []store.AdminToken
	Days     []int
	NewToken string
	Name     string
	Addrs    string
	DaysSel  int
	ClientIP string
	Now      time.Time
}

func (s *Server) handleAPITokens(w http.ResponseWriter, r *http.Request) {
	s.showAPITokens(w, r, http.StatusOK, &apiTokensData{DaysSel: 90}, "")
}

func (s *Server) showAPITokens(w http.ResponseWriter, r *http.Request, status int, d *apiTokensData, errMsg string) {
	list, err := s.store.AdminTokens(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.List, d.Days, d.ClientIP, d.Now = list, apiTokenDays, clientIP(r), s.now()
	p := &Page{Title: "Admin API", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	w.Header().Set("Cache-Control", "no-store") // the new token is on the page once
	s.render(w, r, status, "apitokens", p)
}

// parseTokenAddrs checks the addresses a token may be used from: IP
// addresses or networks, at least one.
func parseTokenAddrs(text string) ([]string, error) {
	var out []string
	for _, v := range strings.Fields(text) {
		if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
			out = append(out, a.Unmap().String())
			continue
		}
		p, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, uiMsg("Not an IP address or network.")
		}
		if p.Bits() == 0 {
			return nil, uiMsg("A token cannot allow every address; enter the address of the console that uses it.")
		}
		out = append(out, p.Masked().String())
	}
	if len(out) == 0 {
		return nil, uiMsg("Enter at least one address the token may be used from.")
	}
	if len(out) > maxAPITokenAddrs {
		return nil, uiMsg("At most 20 addresses or networks.")
	}
	return out, nil
}

func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	d := &apiTokensData{Name: strings.TrimSpace(r.FormValue("name")), Addrs: r.FormValue("addrs")}
	d.DaysSel, _ = strconv.Atoi(r.FormValue("days"))
	bad := func(msg uiMsg) { s.showAPITokens(w, r, http.StatusBadRequest, d, string(msg)) }
	if d.Name == "" || len([]rune(d.Name)) > 60 {
		bad(uiMsg("Give the token a name (up to 60 characters)."))
		return
	}
	valid := false
	for _, n := range apiTokenDays {
		valid = valid || n == d.DaysSel
	}
	if !valid {
		bad(uiMsg("Choose how long the token is valid."))
		return
	}
	addrs, err := parseTokenAddrs(d.Addrs)
	if err != nil {
		bad(uiMsg(err.Error()))
		return
	}
	// Step-up: a current authenticator code, so an open browser alone is
	// not enough. The same limits as the sign-in apply to guessing it.
	if until := s.guard.blocked(r.Context(), clientIP(r)); !until.IsZero() || s.guard.userThrottled(u.Email) {
		s.showAPITokens(w, r, http.StatusTooManyRequests, d, "Too many failed attempts. Try again later.")
		return
	}
	if !u.TOTPEnabled {
		bad(uiMsg("Set up two-factor sign-in with an authenticator app first."))
		return
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	step, ok := auth.TOTPVerify(tf.Secret, r.FormValue("code"), s.now(), tf.LastStep)
	if ok {
		ok, _ = s.store.UseTOTPStep(r.Context(), u.ID, step)
	}
	if !ok {
		s.guard.fail(r.Context(), clientIP(r), u.Email, "admin API token")
		bad(uiMsg("The code is wrong or was already used."))
		return
	}
	tok, t, err := s.store.CreateAdminToken(r.Context(), store.AdminToken{Name: d.Name, Scopes: []string{"read"}, AllowedIPs: addrs, CreatedBy: u.ID,
		ExpiresAt: s.now().AddDate(0, 0, d.DaysSel)})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "admin_token.create", "admin_token:"+t.Prefix, "admin API token %q (read) for %s, valid %d days", t.Name, strings.Join(addrs, ", "), d.DaysSel)
	s.notifyAdmins(r.Context(), mailText{Subject: "An admin API token was made",
		Lines: [][]any{{"%s made the admin API token %q (read only, valid %d days, from %s).", u.Email, t.Name, d.DaysSel, strings.Join(addrs, ", ")},
			{"If this was not expected, revoke it under Settings → Admin API."}}}, "/settings/api")
	s.showAPITokens(w, r, http.StatusOK, &apiTokensData{NewToken: tok, DaysSel: 90}, "")
}

func (s *Server) handleAPITokenRevoke(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	t, err := s.store.RevokeAdminToken(r.Context(), id)
	if err != nil {
		s.redirectErr(w, r, "/settings/api", "The token is already revoked or does not exist.")
		return
	}
	s.audit(r, "admin_token.revoke", "admin_token:"+t.Prefix, "admin API token %q revoked", t.Name)
	s.redirect(w, r, "/settings/api", "Revoked.")
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return
	}
	prefix, err := s.store.DeleteAdminToken(r.Context(), id)
	if err != nil {
		s.redirectErr(w, r, "/settings/api", "Only revoked or expired tokens can be removed.")
		return
	}
	s.audit(r, "admin_token.delete", "admin_token:"+prefix, "revoked or expired admin API token removed from the list")
	s.redirect(w, r, "/settings/api", "Removed.")
}

// revokeTokensAfter revokes the admin API tokens of a user whose master
// password just changed (also by recovery): whoever had the account before
// must not keep a token made with it.
func (s *Server) revokeTokensAfter(r *http.Request, userID int64, email string) {
	n, err := s.store.RevokeAdminTokensOf(r.Context(), userID)
	if err != nil {
		s.log.Error("revoking admin API tokens", "err", err)
		return
	}
	if n > 0 {
		s.auditAs(r, email, "admin_token.revoke", "user:"+email, "%d admin API token(s) revoked after a new master password", n)
	}
}
