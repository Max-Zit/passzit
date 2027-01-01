package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/max-zit/passzit/internal/store"
)

// approved is the held request that runs now (in the context of its replay).
type approved struct {
	id              int64
	by              string // who asked for it
	state           string
	action, summary string
	changes         []store.ApprovalChange
	// noTurn is set when another change was still being saved (takeTurn):
	// nothing ran.
	noTurn *bool
}

// same tells whether the replay would do what the request said it does.
func (a approved) same(h approval) bool {
	return a.action == h.action && a.summary == h.summary && slices.Equal(a.changes, h.changes)
}

// errRequesterGone is the result of an approved request of somebody who is no
// administrator any more.
const errRequesterGone = "the administrator who asked for it is not an active administrator any more"

// approval is what a sensitive action tells before it may be held: what it
// does, what it changes, and the state it was decided in.
type approval struct {
	action, summary, back string
	// state is what the action starts from (approvalState); when it is another
	// one at the approval, the form is older than what it would replace.
	state   string
	changes []store.ApprovalChange
}

// approvalState condenses the state an action starts from.
func approvalState(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:16])
}

// userState is what an action on an account starts from.
func userState(u *store.User) string {
	return approvalState([]any{u.ID, u.Email, u.Role, u.Disabled, u.TOTPEnabled, u.SSOLinked})
}

// staleApproval refuses an approved request whose state changed since it
// was made (true: the handler stops). Without a replay it does nothing.
func (s *Server) staleApproval(w http.ResponseWriter, r *http.Request, state, back string) bool {
	a, ok := r.Context().Value(approvedKey{}).(approved)
	if !ok || a.state == state {
		return false
	}
	s.redirectErr(w, r, back, "This was changed after the request was made, so the request no longer fits. Make the change again.")
	return true
}

// requesterActive tells whether the administrator who asked still is one.
func (s *Server) requesterActive(ctx context.Context, email string) bool {
	u, err := s.store.UserByEmail(ctx, email)
	return err == nil && u.IsAdmin() && !u.Disabled
}

// settingLabels are the names of settings as their pages show them, the
// ones that matter most first.
var settingLabels = []struct{ key, label string }{
	{"four_eyes", "Four-eyes principle"}, {"role", "Role"}, {"disabled", "Disabled"}, {"name", "Full name"},
	{"protocol", "Protocol"}, {"issuer", "Issuer"}, {"metadata_url", "Metadata URL of the identity provider"}, {"metadata_xml", "or its metadata XML"},
	{"client_id", "Client ID"}, {"client_secret", "Client secret"}, {"label", "Name on the sign-in page"},
	{"required", "Users must sign in through the identity provider (administrators may still sign in without it)"},
	{"require_totp", "Also ask for PassZit's own second factor after the identity provider"},
	{"enabled", "Check accounts in the directory"}, {"url", "Server"}, {"starttls", "StartTLS (for ldap://)"}, {"bind_dn", "Service account (DN)"}, {"bind_password", "Password"},
	{"base_dn", "Base DN"}, {"user_filter", "User filter"}, {"nested_groups", "Follow groups in groups (Active Directory)"},
	{"sync_groups", "PassZit groups follow the directory groups of the same name"}, {"email_claim", "Claim with the e-mail address"}, {"groups_claim", "Claim with the groups"}, {"ca_cert", "CA certificate"},
	{"mgmt_listen", "Listen address"}, {"mgmt_allowed", "Allowed networks"}, {"trusted_proxies", "Trusted reverse proxies"}, {"public_url", "Public address"},
	{"session_hours", "Session length (hours)"}, {"idle_minutes", "Sign out after inactivity (minutes)"}, {"max_attempts", "Failed sign-ins before a block"},
	{"window_minutes", "Counting period (minutes)"}, {"block_minutes", "Block length (minutes)"}, {"invite_days", "Invitations valid for (days)"},
	{"ext_days", "Browser extensions stay signed in (days)"}, {"ext_idle_days", "Sign extensions out after not being used for (days)"}, {"trusted_api_clients", "Trusted API clients"},
	{"backup_enabled", "Back up every day"}, {"backup_hour", "At (server time)"}, {"backup_keep", "Keep the newest"},
	{"passphrase", "Passphrase"}, {"sftp_enabled", "Copy every backup to another server over SFTP"}, {"sftp_host", "Server"}, {"sftp_port", "Port"}, {"sftp_user", "User"},
	{"sftp_password", "Password"}, {"sftp_key", "Private key"}, {"sftp_dir", "Folder"},
	{"lock_minutes", "Lock the vault after inactivity (minutes)"}, {"clipboard_seconds", "Clear copied passwords after (seconds)"}, {"min_password_length", "Minimum master password length"},
	{"trash_days", "Empty the trash after (days)"}, {"history_count", "Former passwords kept per item"}, {"max_file_mb", "Largest attached file (MB)"}, {"storage_mb", "Storage for files per user (MB)"},
	{"items_mb", "Storage for items per user (MB)"},
	{"breach_check", "Let users check their passwords against known data breaches (Have I Been Pwned)"}, {"shared_admins_only", "Only administrators may create shared vaults"},
	{"no_export", "Users may not export their vaults"}, {"no_sends", "Users may not make secret links"}, {"kdf", "Key derivation (Argon2id)"},
	{"mail_enabled", "Send e-mail"}, {"mail_to", "Administrators' addresses"}, {"mail_host", "SMTP server"}, {"mail_port", "Port"}, {"mail_security", "Connection"},
	{"mail_username", "User name"}, {"mail_password", "Password"}, {"mail_from", "Sender address"}, {"mail_language", "Language of the administrators' mail"},
}

// secretSettings are never shown, only that they change.
var secretSettings = map[string]bool{"mail_password": true, "client_secret": true, "bind_password": true, "cloudflare_token": true, "metadata_xml": true, "ca_cert": true,
	"passphrase": true, "sftp_password": true, "sftp_key": true}

// settingChanges lists the settings that differ.
func settingChanges(old, now any) []store.ApprovalChange {
	flat := func(v any) map[string]any {
		m := map[string]any{}
		b, _ := json.Marshal(v)
		_ = json.Unmarshal(b, &m)
		return m
	}
	show := func(v any) string {
		switch x := v.(type) {
		case nil:
			return ""
		case bool:
			if x {
				return "On"
			}
			return "Off"
		case string:
			return x
		case []any:
			p := make([]string, 0, len(x))
			for _, e := range x {
				p = append(p, fmt.Sprint(e))
			}
			return strings.Join(p, ", ")
		case map[string]any:
			b, _ := json.Marshal(x)
			return string(b)
		}
		return fmt.Sprint(v)
	}
	a, b := flat(old), flat(now)
	label, rank := map[string]string{}, map[string]int{}
	for i, l := range settingLabels {
		label[l.key], rank[l.key] = l.label, i+1
	}
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var diff []string
	for k := range keys {
		x, y := show(a[k]), show(b[k])
		if _, isBool := b[k].(bool); isBool && x == "" {
			x = "Off"
		}
		if _, isBool := a[k].(bool); isBool && y == "" {
			y = "Off"
		}
		if x != y || (secretSettings[k] && fmt.Sprint(a[k]) != fmt.Sprint(b[k])) {
			diff = append(diff, k)
		}
	}
	sort.Slice(diff, func(i, j int) bool {
		ri, rj := rank[diff[i]], rank[diff[j]]
		if ri == 0 {
			ri = 1000
		}
		if rj == 0 {
			rj = 1000
		}
		return ri < rj || ri == rj && diff[i] < diff[j]
	})
	out := []store.ApprovalChange{}
	for _, k := range diff {
		c := store.ApprovalChange{Label: orDefault(label[k], strings.ReplaceAll(k, "_", " "))}
		if secretSettings[k] {
			c.To = "changed"
		} else {
			c.From, c.To = show(a[k]), show(b[k])
			// a long list or text: what goes and what comes, so that a small
			// difference cannot hide in it
			if len(c.From)+len(c.To) > longChange {
				c.From, c.To = longDiff(a[k], b[k], c.From, c.To)
			}
			if _, isBool := orAny(a[k], b[k]).(bool); isBool {
				c.From, c.To = orDefault(c.From, "Off"), orDefault(c.To, "Off")
			}
		}
		out = append(out, c)
	}
	return out
}

// longChange is up to how many characters both values are shown whole.
const longChange = 600

// longDiff shows of two long values only what differs, with some of what
// stands around it. Nothing of the difference itself is left out.
func longDiff(a, b any, from, to string) (string, string) {
	x, isA := a.([]any)
	y, isB := b.([]any)
	if (isA || a == nil) && (isB || b == nil) {
		only := func(l, other []any) string {
			has := map[string]int{}
			for _, e := range other {
				has[fmt.Sprint(e)]++
			}
			var p []string
			for _, e := range l {
				if v := fmt.Sprint(e); has[v] > 0 {
					has[v]--
				} else {
					p = append(p, v)
				}
			}
			return strings.Join(p, ", ")
		}
		if gone, come := only(x, y), only(y, x); gone != "" || come != "" {
			if gone != "" {
				gone = "− " + gone
			}
			if come != "" {
				come = "+ " + come
			}
			return gone, come
		}
		return from, to // another order
	}
	f, t := []rune(from), []rune(to)
	i := 0
	for i < len(f) && i < len(t) && f[i] == t[i] {
		i++
	}
	j := 0
	for j < len(f)-i && j < len(t)-i && f[len(f)-1-j] == t[len(t)-1-j] {
		j++
	}
	const around = 40
	cut := func(r []rune) string {
		s, e := max(0, i-around), min(len(r), len(r)-j+around)
		out := string(r[s:e])
		if s > 0 {
			out = "…" + out
		}
		if e < len(r) {
			out += "…"
		}
		return out
	}
	return cut(f), cut(t)
}

func orAny(a, b any) any {
	if a != nil {
		return a
	}
	return b
}

// syncsGroups tells whether groups follow a company directory by name.
func (s *Server) syncsGroups(ctx context.Context) bool {
	c, err := s.ssoSettings(ctx)
	l, lerr := s.ldapSettings(ctx)
	return err != nil || lerr != nil || c.Protocol != "" && c.SyncGroups || l.Enabled && l.SyncGroups
}

// approvedRun tells whether this is the replay of a request a second
// administrator approved.
func approvedRun(r *http.Request) bool {
	_, ok := r.Context().Value(approvedKey{}).(approved)
	return ok
}

// freshCode asks for a current authenticator code in the form field "code",
// for changes that an open browser alone must not be able to make. msg is
// empty when it is right. The code is taken out of the form, so a held
// request does not keep it, and its replay needs none: the requester gave
// one, and the second administrator decided.
func (s *Server) freshCode(r *http.Request, what string) (msg string) {
	if approvedRun(r) {
		return ""
	}
	msg, _ = s.confirmCode(r, userFrom(r), r.PostFormValue("code"), what)
	r.PostForm.Del("code")
	r.Form.Del("code")
	return msg
}
