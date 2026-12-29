package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/passzit/internal/store"
)

// ---- shared vaults: the browser seals the vault key to each member's
// public key; the server keeps the members and their rights.

func (s *Server) sharingErr(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrLastManager):
		apiError(w, http.StatusConflict, "last_manager", s.msg(r, "A vault needs at least one manager."))
	case errors.Is(err, store.ErrOwnMembership):
		apiError(w, http.StatusForbidden, "own", s.msg(r, err.Error()))
	case errors.Is(err, store.ErrLimitedManager):
		apiError(w, http.StatusForbidden, "limited_manager", s.msg(r, err.Error()))
	case errors.Is(err, store.ErrGroupWaits), errors.Is(err, store.ErrHeldKey):
		apiError(w, http.StatusConflict, "group_waits", s.msg(r, err.Error()))
	case errors.Is(err, store.ErrGroupMembership):
		apiError(w, http.StatusConflict, "group_member", s.msg(r, err.Error()))
	case errors.Is(err, store.ErrConflict):
		apiError(w, http.StatusConflict, "exists", s.msg(r, "The name is already used."))
	default:
		s.vaultErr(w, r, err)
	}
}

func (s *Server) apiDirectory(w http.ResponseWriter, r *http.Request) {
	d, err := s.store.Directory(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

type createVaultReq struct {
	ID         string `json:"id"`
	Data       string `json:"data"`
	WrappedKey string `json:"wrapped_key"`
}

func (s *Server) apiCreateVault(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if s.policy(r.Context()).SharedAdminsOnly && u.Role != "admin" {
		apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Only administrators may create shared vaults."))
		return
	}
	if !s.ownActionOK(w, r) {
		return
	}
	var q createVaultReq
	if !readJSON(w, r, 8<<10, &q) {
		return
	}
	if err := s.store.CreateVault(r.Context(), u.ID, q.ID, q.Data, q.WrappedKey); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.create", "vault:"+q.ID, "shared vault created")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type renameVaultReq struct {
	Data string `json:"data"`
	// KeyVersion is the vault key the name is sealed with
	KeyVersion *int `json:"key_version"`
}

func (s *Server) apiRenameVault(w http.ResponseWriter, r *http.Request) {
	if !s.ownActionOK(w, r) {
		return
	}
	var q renameVaultReq
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	id := r.PathValue("id")
	if err := s.store.RenameVault(r.Context(), userFrom(r).ID, id, q.Data, q.KeyVersion); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.rename", "vault:"+id, "shared vault renamed")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiDeleteVault(w http.ResponseWriter, r *http.Request) {
	if !s.ownActionOK(w, r) {
		return
	}
	id := r.PathValue("id")
	if err := s.store.DeleteVault(r.Context(), userFrom(r).ID, id); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.delete", "vault:"+id, "shared vault deleted with its items")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type vaultMembersResp struct {
	Members []store.Member     `json:"members"`
	Groups  []store.VaultGroup `json:"groups"`
	// Services are the FullZit consoles that may read the vault.
	Services []store.VaultService `json:"services"`
}

func (s *Server) apiVaultMembers(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id := r.PathValue("id")
	m, err := s.store.VaultMembers(r.Context(), u.ID, id)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	g, err := s.store.VaultGroups(r.Context(), u.ID, id)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	v, err := s.store.VaultServices(r.Context(), id)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, vaultMembersResp{Members: m, Groups: g, Services: append([]store.VaultService{}, v...)})
}

func (s *Server) apiPutMember(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	var q store.MemberChange
	if !readJSON(w, r, 4<<10, &q) {
		return
	}
	id := r.PathValue("id")
	res, err := s.store.PutMember(r.Context(), u.ID, u.Email, id, q)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	if res.Unchanged {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	// the rights as stored, not as asked: through a group they come from
	// the group, temporary rights may stay, a limited manager's grants end
	const at = "2006-01-02 15:04 UTC"
	var b strings.Builder
	if res.Added {
		fmt.Fprintf(&b, "user %d added with rights %s", q.UserID, res.Rights)
	} else {
		fmt.Fprintf(&b, "rights of user %d set to %s", q.UserID, res.Rights)
	}
	if res.RightsUntil != nil {
		fmt.Fprintf(&b, " until %s, then %s", res.RightsUntil.UTC().Format(at), res.BaseRights)
	}
	if q.GroupID != nil {
		fmt.Fprintf(&b, " through group %d", *q.GroupID)
	}
	if res.ExpiresAt != nil {
		fmt.Fprintf(&b, "; access until %s", res.ExpiresAt.UTC().Format(at))
	}
	if res.TemporaryEnded {
		b.WriteString("; temporary rights ended")
	}
	s.audit(r, "vault.member", "vault:"+id, "%s", b.String())
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiRemoveMember(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id := r.PathValue("id")
	target, err := strconv.ParseInt(r.PathValue("user"), 10, 64)
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", s.msg(r, "Not found."))
		return
	}
	if err := s.store.RemoveMember(r.Context(), u.ID, id, target); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	if target == u.ID {
		s.audit(r, "vault.leave", "vault:"+id, "left the shared vault")
	} else {
		s.audit(r, "vault.member.remove", "vault:"+id, "user %d removed", target)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// Requests that may carry large bodies (a key rotation of a large vault,
// an import batch) are read a few at a time across the whole server: each
// may hold many megabytes in memory.
const (
	bigBodySize  = 8 << 20
	bigBodySlots = 4
	// files and secret links are smaller but arrive over slow lines: they
	// have slots of their own, so they never hold up a rotation or import
	uploadSlots = 12
)

var (
	bigBodies = make(chan struct{}, bigBodySlots)
	uploads   = make(chan struct{}, uploadSlots)
	// bigBodyWait is how long a request waits for a slot (tests shorten it)
	bigBodyWait = 30 * time.Second
)

// bigBody takes a slot for a request body of up to limit bytes (small ones
// need none). It answers 503 when no slot frees up in time; release must
// be called when ok.
func (s *Server) bigBody(w http.ResponseWriter, r *http.Request, limit int64) (release func(), ok bool) {
	return s.bodySlot(w, r, limit, bigBodies)
}

// upload is bigBody for a file or secret link of at most limit bytes. A
// request that says it is small needs no slot.
func (s *Server) upload(w http.ResponseWriter, r *http.Request, limit int64) (release func(), ok bool) {
	if r.ContentLength >= 0 && r.ContentLength < limit {
		limit = r.ContentLength
	}
	return s.bodySlot(w, r, limit, uploads)
}

// userSlots counts the slots each user holds or waits for: one person takes
// at most half of a kind, so slow requests of one never stop the others.
var userSlots = struct {
	mu sync.Mutex
	n  map[string]int
}{n: map[string]int{}}

func (s *Server) bodySlot(w http.ResponseWriter, r *http.Request, limit int64, slots chan struct{}) (release func(), ok bool) {
	if limit < bigBodySize {
		return func() {}, true
	}
	busy := func() (func(), bool) {
		w.Header().Set("Retry-After", "30")
		apiError(w, http.StatusServiceUnavailable, "busy", s.msg(r, "The server is busy with other large requests. Try again in a minute."))
		return nil, false
	}
	key := strconv.Itoa(cap(slots)) + "|" + strconv.FormatInt(userFrom(r).ID, 10)
	userSlots.mu.Lock()
	if userSlots.n[key] >= cap(slots)/2 {
		userSlots.mu.Unlock()
		return busy()
	}
	userSlots.n[key]++
	userSlots.mu.Unlock()
	free := func() {
		userSlots.mu.Lock()
		defer userSlots.mu.Unlock()
		if userSlots.n[key]--; userSlots.n[key] <= 0 {
			delete(userSlots.n, key)
		}
	}
	t := time.NewTimer(bigBodyWait)
	defer t.Stop()
	select {
	case slots <- struct{}{}:
		return func() { <-slots; free() }, true
	case <-r.Context().Done():
	case <-t.C:
	}
	free()
	return busy()
}

func (s *Server) apiRotateVault(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// The request holds every item of the vault sealed again: its limit
	// follows the vault's size (only for its managers).
	limit, err := s.store.RotationLimit(r.Context(), userFrom(r).ID, id)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	release, ok := s.bigBody(w, r, limit)
	if !ok {
		return
	}
	defer release()
	// a large vault takes longer than the server's usual read time
	rc := http.NewResponseController(w)
	d := time.Minute + time.Duration(limit>>20)*time.Second // about 1 MB/s
	_ = rc.SetReadDeadline(time.Now().Add(d))
	_ = rc.SetWriteDeadline(time.Now().Add(d + time.Minute))
	var q store.Rotation
	if !readJSON(w, r, limit, &q) {
		return
	}
	rev, err := s.store.RotateVault(r.Context(), userFrom(r).ID, id, q)
	if err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.rotate", "vault:"+id, "new vault key (%d members, %d services, %d items sealed again)", len(q.Members), len(q.Services), len(q.Items))
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

type vaultGroupReq struct {
	GroupID int64  `json:"group_id"`
	Rights  string `json:"rights"`
}

func (s *Server) apiPutVaultGroup(w http.ResponseWriter, r *http.Request) {
	var q vaultGroupReq
	if !readJSON(w, r, 1<<10, &q) {
		return
	}
	id := r.PathValue("id")
	if err := s.store.PutVaultGroup(r.Context(), userFrom(r).ID, id, q.GroupID, q.Rights); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.group", "vault:"+id, "group %d given rights %s", q.GroupID, q.Rights)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiRemoveVaultGroup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	g, err := strconv.ParseInt(r.PathValue("group"), 10, 64)
	if err != nil {
		apiError(w, http.StatusNotFound, "not_found", s.msg(r, "Not found."))
		return
	}
	if err := s.store.RemoveVaultGroup(r.Context(), userFrom(r).ID, id, g); err != nil {
		s.sharingErr(w, r, err)
		return
	}
	s.audit(r, "vault.group.remove", "vault:"+id, "group %d removed", g)
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) apiPendingAccess(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.PendingAccess(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if p == nil {
		p = []store.Pending{}
	}
	writeJSON(w, http.StatusOK, p)
}

type groupRef struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Members int    `json:"members"`
}

// apiGroups lists the groups (names only) for administrators and the
// managers of shared vaults.
func (s *Server) apiGroups(w http.ResponseWriter, r *http.Request) {
	if u := userFrom(r); !u.IsAdmin() {
		ok, err := s.store.ManagesSharedVault(r.Context(), u.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if !ok {
			apiError(w, http.StatusForbidden, "forbidden", s.msg(r, "Only administrators and managers of shared vaults see the groups."))
			return
		}
	}
	all, err := s.store.Groups(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	out := make([]groupRef, 0, len(all))
	for _, g := range all {
		out = append(out, groupRef{ID: g.ID, Name: g.Name, Members: len(g.Members)})
	}
	writeJSON(w, http.StatusOK, out)
}

type moveReq struct {
	VaultID  string `json:"vault_id"`
	Data     string `json:"data"`
	Revision int64  `json:"revision"`
	// KeyVersion is the key of the target vault the data is sealed with
	KeyVersion *int `json:"key_version,omitempty"`
}

func (s *Server) apiMoveItem(w http.ResponseWriter, r *http.Request) {
	if s.oldPage(w, r) {
		return
	}
	var q moveReq
	if !readJSON(w, r, store.MaxItemData+1024, &q) {
		return
	}
	id := r.PathValue("id")
	rev, mv, err := s.store.MoveItem(r.Context(), userFrom(r).ID, id, q.VaultID, q.Data, q.Revision, q.KeyVersion)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	// items leaving or entering a shared vault are in its log (the other
	// members lose or gain them)
	if mv.From != mv.To && (mv.FromShared || mv.ToShared) {
		target := "vault:" + mv.From
		if !mv.FromShared {
			target = "vault:" + mv.To
		}
		s.audit(r, "item.move", target, "item %s moved from vault %s to vault %s", id, mv.From, mv.To)
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}

func (s *Server) apiKnownKeys(w http.ResponseWriter, r *http.Request) {
	k, rev, err := s.store.KnownKeys(r.Context(), userFrom(r).ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, knownKeys{Data: k, Revision: &rev})
}

type knownKeys struct {
	Data string `json:"data"`
	// Revision is the one the list was read with; a page from before 0.9.16
	// sends none and is not checked.
	Revision *int64 `json:"revision,omitempty"`
}

func (s *Server) apiSetKnownKeys(w http.ResponseWriter, r *http.Request) {
	var q knownKeys
	if !readJSON(w, r, 300<<10, &q) {
		return
	}
	rev, err := s.store.SetKnownKeys(r.Context(), userFrom(r).ID, q.Data, q.Revision)
	if err != nil {
		s.vaultErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, revResp{Revision: rev})
}
