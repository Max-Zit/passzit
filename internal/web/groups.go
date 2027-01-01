package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/max-zit/passzit/internal/store"
)

// Groups (administrators): a vault manager gives a group access to a
// shared vault; its members get the vault key from a manager's browser.

type groupsData struct {
	Groups []store.Group
	Users  []*store.User
	Edit   *store.Group
	Member map[int64]bool
	// Sole: members who alone manage shared vaults through the group (how
	// many); Only: vaults managed only through it (deleting is refused)
	Sole map[int64]int
	Only int
}

func (s *Server) showGroups(w http.ResponseWriter, r *http.Request, edit *store.Group) {
	groups, err := s.store.Groups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	users, err := s.store.Users(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &groupsData{Groups: groups, Edit: edit, Member: map[int64]bool{}}
	for _, u := range users {
		if !u.Disabled {
			d.Users = append(d.Users, u)
		}
	}
	if edit != nil {
		for _, id := range edit.Members {
			d.Member[id] = true
		}
		if d.Sole, d.Only, err = s.store.GroupManagers(r.Context(), edit.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "groups", &Page{Title: "Groups", Nav: "groups", Data: d})
}

func (s *Server) handleGroups(w http.ResponseWriter, r *http.Request) { s.showGroups(w, r, nil) }

func (s *Server) handleGroup(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	g, err := s.store.Group(r.Context(), id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	s.showGroups(w, r, g)
}

func groupErr(err error) string {
	if errors.Is(err, store.ErrConflict) {
		return "The name is already used."
	}
	return strings.ToUpper(err.Error()[:1]) + err.Error()[1:] + "."
}

func (s *Server) handleGroupSave(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64) // 0 for a new group
	back := "/groups"
	_ = r.ParseForm()
	var members []int64
	seen := []int64{} // the members this was decided for
	if id > 0 {
		back = fmt.Sprintf("/groups/%d", id)
		g, err := s.store.Group(r.Context(), id)
		if err != nil {
			s.notFound(w, r)
			return
		}
		seen = append(seen, g.Members...)
		for _, v := range r.PostForm["member"] {
			if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				members = append(members, n)
			}
		}
		// A new member gets the vault keys of the group's vaults from the
		// managers' browsers: with four-eyes on, a second administrator
		// approves it (an administrator cannot give himself such access).
		state := approvalState([]any{g.ID, g.Name, g.Description, slices.Sorted(slices.Values(g.Members))})
		if s.staleApproval(w, r, state, back) {
			return
		}
		name := strings.TrimSpace(r.PostFormValue("name"))
		names := s.newGroupMembers(r, g, members)
		// While groups follow a company directory by name, another name
		// lets other people in: it waits like adding them.
		renamed := !strings.EqualFold(name, g.Name) && s.syncsGroups(r.Context())
		if names != "" || renamed {
			summary := fmt.Sprintf("add %s to the group %q", names, g.Name)
			if names == "" {
				summary = fmt.Sprintf("rename the group %q to %q", g.Name, name)
			}
			var changes []store.ApprovalChange
			if name != g.Name {
				changes = append(changes, store.ApprovalChange{Label: "Name", From: g.Name, To: clip(name, 80)})
			}
			if desc := strings.TrimSpace(r.PostFormValue("description")); desc != g.Description {
				changes = append(changes, store.ApprovalChange{Label: "Description", From: g.Description, To: desc})
			}
			emails := s.userEmails(r)
			var out []int64
			for _, m := range g.Members {
				if !slices.Contains(members, m) {
					out = append(out, m)
				}
			}
			if names != "" {
				changes = append(changes, store.ApprovalChange{Label: "People added", To: names})
			}
			if len(out) > 0 {
				changes = append(changes, store.ApprovalChange{Label: "People removed", To: userList(emails, out)})
			}
			if s.holdForApproval(w, r, approval{"group.members", summary, back, state, changes}) {
				return
			}
		}
	}
	text := store.GroupText{Name: r.PostFormValue("name"), Description: strings.TrimSpace(r.PostFormValue("description"))}
	if id > 0 {
		added, removed, err := s.store.ChangeGroup(r.Context(), id, text, members, seen)
		if err != nil {
			if errors.Is(err, store.ErrStale) {
				s.redirectErr(w, r, back, "This was changed after the request was made, so the request no longer fits. Make the change again.")
				return
			}
			if errors.Is(err, store.ErrNotFound) { // deleted meanwhile
				s.notFound(w, r)
				return
			}
			if msg := s.orphanMsg(r, err); msg != "" {
				s.redirectErr(w, r, back, msg)
				return
			}
			var db *pgconn.PgError
			if errors.As(err, &db) {
				s.serverError(w, r, err)
				return
			}
			s.redirectErr(w, r, back, groupErr(err))
			return
		}
		emails := s.userEmails(r)
		s.audit(r, "group.update", fmt.Sprintf("group:%d", id), "group %q saved with %d member(s); added: %s; removed: %s",
			text.Name, len(members), userList(emails, added), userList(emails, removed))
		s.redirect(w, r, back, "Saved. Vault managers give new members access when they open their vault.")
		return
	}
	gid, err := s.store.SaveGroup(r.Context(), 0, text.Name, text.Description)
	if err != nil {
		s.redirectErr(w, r, back, groupErr(err))
		return
	}
	s.audit(r, "group.create", fmt.Sprintf("group:%d", gid), "group %q created", text.Name)
	s.redirect(w, r, fmt.Sprintf("/groups/%d", gid), "The group is created. Choose its members.")
}

func (s *Server) handleGroupDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	g, err := s.store.Group(r.Context(), id)
	if err != nil {
		s.notFound(w, r)
		return
	}
	if err := s.store.DeleteGroup(r.Context(), id); err != nil {
		if msg := s.orphanMsg(r, err); msg != "" {
			s.redirectErr(w, r, fmt.Sprintf("/groups/%d", id), msg)
			return
		}
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "group.delete", fmt.Sprintf("group:%d", id), "group %q deleted (members lost the access it gave)", g.Name)
	s.redirect(w, r, "/groups", "Deleted.")
}

// newGroupMembers names the users the form would add to a group ("" when
// it adds nobody).
func (s *Server) newGroupMembers(r *http.Request, g *store.Group, members []int64) string {
	cur := map[int64]bool{}
	for _, id := range g.Members {
		cur[id] = true
	}
	var add []int64
	for _, id := range members {
		if !cur[id] {
			cur[id] = true
			add = append(add, id)
		}
	}
	if len(add) == 0 {
		return ""
	}
	return userList(s.userEmails(r), add)
}

// userEmails maps user ids to e-mail addresses (empty when the list fails:
// the ids are still named).
func (s *Server) userEmails(r *http.Request) map[int64]string {
	out := map[int64]string{}
	users, err := s.store.Users(r.Context())
	if err != nil {
		return out
	}
	for _, u := range users {
		out[u.ID] = u.Email
	}
	return out
}

// userList names users as "e-mail (id N)" for the audit log; "none" for
// no one.
func userList(emails map[int64]string, ids []int64) string {
	if len(ids) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if e := emails[id]; e != "" {
			parts = append(parts, fmt.Sprintf("%s (id %d)", e, id))
		} else {
			parts = append(parts, fmt.Sprintf("id %d", id))
		}
	}
	return strings.Join(parts, ", ")
}

// orphanMsg explains a group change that was refused because shared vaults
// would be left without a manager ("" for other errors).
func (s *Server) orphanMsg(r *http.Request, err error) string {
	var oe *store.OrphanError
	if !errors.As(err, &oe) {
		return ""
	}
	return s.msg(r, "Not saved: %d shared vault(s) would be left without a manager, because %s manage(s) them only through this group. First make another member a manager of those vaults (web vault → the vault → Members), then try again.",
		oe.Vaults, strings.Join(oe.Users, ", "))
}

// orphanedBySync records that the company directory took the last manager
// of shared vaults away (the directory decides; the vaults keep working for
// their members, but nobody can share them or give them a new key until a
// manager is back in the group).
func (s *Server) orphanedBySync(r *http.Request, email string, n int) {
	s.log.Warn("group sync left shared vaults without a manager", "user", email, "vaults", n)
	s.auditAs(r, email, "vault.orphaned", "user:"+email, "the company directory removed %s from a group: %d shared vault(s) have no manager now (the key is held for %s)", email, n, email)
	s.notifyAdmins(r.Context(), mailText{Subject: "Shared vaults without a manager",
		Lines: [][]any{{"The company directory removed %s from a group. %d shared vault(s) have no manager now: their members still use them, but nobody can share them or give them a new key.", email, n},
			{"PassZit holds the vault key for %s. When this person is in a group with access to those vaults again (in the company directory, or added by hand under Groups), they manage the vaults again and can make another member a manager. Do not delete the account before: without it, nobody can manage the vaults any more.", email}}}, "/groups")
}
