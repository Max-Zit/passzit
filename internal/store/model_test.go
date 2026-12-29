package store

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/max-zit/passzit/internal/testdb"
)

func tagSeal(k int64) string { // SealedOK form with the key's number inside
	b := make([]byte, 60)
	_, _ = rand.Read(b)
	b[0] = 1
	binary.BigEndian.PutUint64(b[1:], uint64(k))
	return base64.RawURLEncoding.EncodeToString(b)
}
func tagSealTo(k int64) string {
	b := make([]byte, 92)
	_, _ = rand.Read(b)
	b[32] = 1
	binary.BigEndian.PutUint64(b[33:], uint64(k))
	return base64.RawURLEncoding.EncodeToString(b)
}
func tagOf(s string) int64 {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return int64(binary.BigEndian.Uint64(b[1:]))
}
func tagOfTo(s string) int64 {
	b, _ := base64.RawURLEncoding.DecodeString(s)
	return int64(binary.BigEndian.Uint64(b[33:]))
}
func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&15|64, b[8]&63|128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

type mirror struct {
	rev   int64
	items map[string]int64
	vault map[string]string
}

// TestModel lets ten people change the same few vaults, groups and items at
// random, all at once, and checks after every round what must always hold:
// one key per vault, nobody in through a group they left, a manager in every
// vault, devices that sync in steps equal to a full sync, no request ended by
// a deadlock. PASSZIT_MODEL_SECONDS runs it longer (before a release).
func TestModel(t *testing.T) {
	secs, _ := strconv.Atoi(os.Getenv("PASSZIT_MODEL_SECONDS"))
	rush := os.Getenv("PASSZIT_MODEL_DISABLE") != "" // many accounts disabled and enabled
	if secs == 0 {
		secs = 4
	}
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const N = 6
	users := make([]int64, N)
	for i := range users {
		if err := s.db.QueryRow(ctx, `INSERT INTO users(email, display_name, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key, created_at, password_changed_at)
		VALUES($1,'','admin','{}','s','h','w','p','w',now(),now()) RETURNING id`, fmt.Sprintf("u%d@example.com", i)).Scan(&users[i]); err != nil {
			t.Fatal(err)
		}
	}
	var groups []int64
	for i := 0; i < 3; i++ {
		g, err := s.SaveGroup(ctx, 0, fmt.Sprintf("g%d", i), "")
		if err != nil {
			t.Fatal(err)
		}
		groups = append(groups, g)
	}
	var keys atomic.Int64
	var mu sync.Mutex
	errs := map[string]int{}
	oks := map[string]int{}
	expected := []error{ErrStale, ErrStaleKey, ErrForbidden, ErrNotFound, ErrLastManager, ErrLastManagerOfVault, ErrOwnMembership, ErrLimitedManager, ErrGroupMembership, ErrGroupWaits, ErrHeldKey, ErrConflict, ErrRequestOpen, ErrRightsHeld, ErrRequestClosed, ErrTooManyOpen}
	note := func(op string, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			oks[op]++
			return
		}
		var oe *OrphanError
		if errors.As(err, &oe) {
			return
		}
		for _, e := range expected {
			if errors.Is(err, e) {
				return
			}
		}
		m := err.Error()
		var pe *pgconn.PgError
		if errors.As(err, &pe) {
			t.Logf("%s: %s | %s | %s", op, pe.Message, pe.Detail, pe.Where)
		}
		if i := strings.Index(m, "(SQLSTATE"); i >= 0 {
			m = m[i:] + " " + m[:min(i, 90)]
		}
		errs[op+": "+m]++
	}
	pick := func(r *mrand.Rand, l []int64) int64 { return l[r.Intn(len(l))] }
	soon := func(r *mrand.Rand) *time.Time {
		if r.Intn(3) > 0 {
			return nil
		}
		x := time.Now().Add(time.Duration(20+r.Intn(1500)) * time.Millisecond)
		return &x
	}
	step := func(r *mrand.Rand) {
		u := pick(r, users)
		if r.Intn(40) == 0 {
			k := keys.Add(1)
			note("create", s.CreateVault(ctx, u, newUUID(), tagSeal(k), tagSealTo(k)))
			return
		}
		if rush && r.Intn(4) == 0 {
			note("updateUser", s.UpdateUser(ctx, u, "", "admin", r.Intn(2) == 0))
			return
		}
		switch r.Intn(30) {
		case 0:
			_, err := s.ExpireMemberships(ctx)
			note("expireMembers", err)
			return
		case 1:
			_, err := s.ExpireRights(ctx)
			note("expireRights", err)
			return
		case 2:
			_, err := s.Housekeeping(ctx, time.Now())
			note("housekeeping", err)
			return
		case 3, 4:
			var g []string
			for i := range groups {
				if r.Intn(3) > 0 {
					g = append(g, fmt.Sprintf("g%d", i))
				}
			}
			_, err := s.SetUserGroups(ctx, u, g)
			note("setUserGroups", err)
			return
		case 5, 6:
			var l []int64
			for _, x := range users {
				if r.Intn(3) > 0 {
					l = append(l, x)
				}
			}
			_, _, err := s.ChangeGroupMembers(ctx, pick(r, groups), l, nil)
			note("groupMembers", err)
			return
		case 7:
			dis := r.Intn(3) == 0
			note("updateUser", s.UpdateUser(ctx, u, "", "admin", dis))
			return
		}
		if a, err := s.UserByID(ctx, u); err != nil || a.Disabled {
			return
		}
		x, err := s.SyncData(ctx, u, 0)
		if err != nil {
			note("sync", err)
			return
		}
		if len(x.Vaults) == 0 {
			return
		}
		v := x.Vaults[r.Intn(len(x.Vaults))]
		k := tagOfTo(v.WrappedKey)
		kv := v.KeyVersion
		var its []Item
		for _, it := range x.Items {
			if it.VaultID == v.ID {
				its = append(its, it)
			}
		}
		switch op := r.Intn(26); {
		case op < 4:
			_, err := s.PutItem(ctx, u, newUUID(), v.ID, tagSeal(k), 0, &kv)
			note("putNew", err)
		case op < 7 && len(its) > 0:
			it := its[r.Intn(len(its))]
			_, err := s.PutItem(ctx, u, it.ID, v.ID, tagSeal(k), it.Revision, &kv)
			note("putEdit", err)
		case op < 9 && len(its) > 0:
			_, _, err := s.TrashItem(ctx, u, its[r.Intn(len(its))].ID)
			note("trash", err)
		case op == 9 && len(its) > 0:
			_, _, err := s.RestoreItem(ctx, u, its[r.Intn(len(its))].ID)
			note("restore", err)
		case op == 10 && len(its) > 0:
			_, _, err := s.PurgeItem(ctx, u, its[r.Intn(len(its))].ID)
			note("purge", err)
		case op < 13 && len(its) > 0:
			to := x.Vaults[r.Intn(len(x.Vaults))]
			it := its[r.Intn(len(its))]
			tv := to.KeyVersion
			_, _, err := s.MoveItem(ctx, u, it.ID, to.ID, tagSeal(tagOfTo(to.WrappedKey)), it.Revision, &tv)
			note("move", err)
		case op < 16:
			ms, err := s.VaultMembers(ctx, u, v.ID)
			if err != nil {
				note("members", err)
				return
			}
			nk := keys.Add(1)
			rot := Rotation{KeyVersion: kv, Data: tagSeal(nk), Members: map[int64]string{}}
			for _, m := range ms {
				rot.Members[m.UserID] = tagSealTo(nk)
			}
			for _, it := range its {
				rot.Items = append(rot.Items, RotatedItem{it.ID, tagSeal(nk), it.Revision})
			}
			_, err = s.RotateVault(ctx, u, v.ID, rot)
			note("rotate", err)
		case op < 19:
			c := MemberChange{UserID: pick(r, users), WrappedKey: tagSealTo(k), Rights: Rights[r.Intn(4)], ExpiresAt: soon(r), KeyVersion: &kv, EndTemporary: r.Intn(4) == 0}
			_, err := s.PutMember(ctx, u, "x", v.ID, c)
			if err != nil && strings.Contains(err.Error(), "disabled") {
				err = nil
			}
			note("putMember", err)
		case op < 21:
			ps, err := s.PendingAccess(ctx, u)
			if err != nil {
				note("pending", err)
				return
			}
			for _, p := range ps {
				if p.VaultID == v.ID {
					g := p.GroupID
					_, err := s.PutMember(ctx, u, "x", v.ID, MemberChange{UserID: p.UserID, WrappedKey: tagSealTo(k), GroupID: &g, KeyVersion: &kv})
					if err != nil && (strings.Contains(err.Error(), "disabled") || strings.Contains(err.Error(), "not in a group")) {
						err = nil
					}
					note("putPending", err)
				}
			}
		case op == 21:
			note("putGroup", s.PutVaultGroup(ctx, u, v.ID, pick(r, groups), Rights[r.Intn(4)]))
		case op == 22:
			note("removeGroup", s.RemoveVaultGroup(ctx, u, v.ID, pick(r, groups)))
		case op == 23:
			note("removeMember", s.RemoveMember(ctx, u, v.ID, pick(r, users)))
		case op == 24:
			id, err := s.CreateAccessRequest(ctx, u, NewAccessRequest{VaultID: v.ID, Rights: Rights[1+r.Intn(3)], Hours: 1, Reason: "x"})
			note("request", err)
			_ = id
		case op == 25:
			rs, err := s.AccessRequests(ctx, u)
			note("requests", err)
			for _, q := range rs {
				if q.Decide {
					a, _ := s.UserByID(ctx, u)
					_, err := s.DecideAccessRequest(ctx, a, q.ID, r.Intn(4) > 0, q.VaultID)
					note("decide", err)
					// rights that end soon instead of in an hour
					_, _ = s.db.Exec(ctx, `UPDATE vault_members SET rights_until=now()+interval '900 ms' WHERE vault_id=$1 AND rights_until IS NOT NULL`, q.VaultID)
					break
				}
			}
			if r.Intn(12) == 0 {
				note("deleteVault", s.DeleteVault(ctx, u, v.ID))
			}
		}
	}
	mirrors := map[int64]*mirror{}
	for _, u := range users {
		mirrors[u] = &mirror{items: map[string]int64{}, vault: map[string]string{}}
	}
	orphanSeen := map[string]bool{}
	bad := map[string]int{}
	end := time.Now().Add(time.Duration(secs) * time.Second)
	seed := time.Now().UnixNano()
	for round := 0; time.Now().Before(end); round++ {
		var wg sync.WaitGroup
		stop := make(chan struct{})
		for w := 0; w < 10; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				r := mrand.New(mrand.NewSource(seed + int64(round*100+w)))
				for i := 0; i < 40; i++ {
					step(r)
				}
			}(w)
		}
		// devices that sync small steps while everything changes
		var wg2 sync.WaitGroup
		for _, u := range users {
			wg2.Add(1)
			go func(u int64) {
				defer wg2.Done()
				m := mirrors[u]
				for {
					x, err := s.SyncData(ctx, u, m.rev)
					if err != nil {
						note("devsync", err)
						return
					}
					if x.Full {
						m.items = map[string]int64{}
					}
					for _, id := range x.Removed {
						delete(m.items, id)
					}
					for _, it := range x.Items {
						m.items[it.ID] = it.Revision
						m.vault[it.ID] = it.VaultID
					}
					m.rev = x.Revision
					select {
					case <-stop:
						return
					case <-time.After(5 * time.Millisecond):
					}
				}
			}(u)
		}
		wg.Wait()
		close(stop)
		wg2.Wait()
		// ---- quiet: invariants
		complain := func(k string, rows ...any) {
			bad[k]++
			if bad[k] <= 2 {
				t.Errorf("round %d: %s %v", round, k, rows)
			}
		}
		// every key and item of a vault under one key
		q, _ := s.db.Query(ctx, `SELECT id::text, data, needs_rotation FROM vaults`)
		type vv struct {
			id, data string
			nr       bool
		}
		vs, err := pgx.CollectRows(q, func(r pgx.CollectableRow) (vv, error) { var v vv; return v, r.Scan(&v.id, &v.data, &v.nr) })
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range vs {
			k := tagOf(v.data)
			q, _ := s.db.Query(ctx, `SELECT wrapped_key FROM vault_members WHERE vault_id=$1`, v.id)
			ks, _ := pgx.CollectRows(q, pgx.RowTo[string])
			for _, x := range ks {
				if tagOfTo(x) != k {
					complain("member key is not the vault's key", v.id)
				}
			}
			q, _ = s.db.Query(ctx, `SELECT data FROM items WHERE vault_id=$1`, v.id)
			ds, _ := pgx.CollectRows(q, pgx.RowTo[string])
			for _, x := range ds {
				if tagOf(x) != k {
					complain("item sealed with another key", v.id)
				}
			}
			var pm, held int
			_ = s.db.QueryRow(ctx, `SELECT count(*) FROM held_members WHERE vault_id=$1`, v.id).Scan(&held)
			_ = s.db.QueryRow(ctx, `SELECT count(*) FROM vault_members m JOIN users u ON u.id=m.user_id AND NOT u.disabled WHERE m.vault_id=$1 AND m.rights='manage' AND rights_until IS NULL AND expires_at IS NULL`, v.id).Scan(&pm)
			if pm == 0 && len(ks) > 1 && held == 0 && !orphanSeen[v.id] {
				orphanSeen[v.id] = true
				complain("vault without a permanent manager", v.id, "members", len(ks))
			}
			if len(ks) == 0 && held == 0 && !orphanSeen["0"+v.id] {
				orphanSeen["0"+v.id] = true
				complain("vault without members", v.id)
			}
		}
		check := func(name, sql string) {
			var n int
			if err := s.db.QueryRow(ctx, sql).Scan(&n); err != nil {
				t.Fatal(name, err)
			}
			if n > 0 {
				complain(name, n)
			}
		}
		check("group membership without being in the group", `SELECT count(*) FROM vault_members m WHERE group_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM group_members g WHERE g.group_id=m.group_id AND g.user_id=m.user_id)`)
		check("group membership without the group's grant", `SELECT count(*) FROM vault_members m WHERE group_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM vault_groups g WHERE g.group_id=m.group_id AND g.vault_id=m.vault_id)`)
		check("base rights without an end or the reverse", `SELECT count(*) FROM vault_members WHERE (base_rights IS NULL) <> (rights_until IS NULL)`)
		// devices that synced in steps have what a full sync gives
		for _, u := range users {
			m := mirrors[u]
			x, err := s.SyncData(ctx, u, m.rev)
			if err != nil {
				t.Fatal(err)
			}
			if x.Full {
				m.items = map[string]int64{}
			}
			for _, id := range x.Removed {
				delete(m.items, id)
			}
			for _, it := range x.Items {
				m.items[it.ID] = it.Revision
				m.vault[it.ID] = it.VaultID
			}
			m.rev = x.Revision
			mine := map[string]bool{}
			for _, v := range x.Vaults {
				mine[v.ID] = true
			}
			for id := range m.items {
				if !mine[m.vault[id]] {
					delete(m.items, id)
				}
			}
			f, _ := s.SyncData(ctx, u, 0)
			full := map[string]int64{}
			for _, it := range f.Items {
				full[it.ID] = it.Revision
			}
			if len(f.Vaults) != len(x.Vaults) {
				m.rev, m.items = f.Revision, full
				continue
			}
			if fmt.Sprint(full) != fmt.Sprint(m.items) {
				d := 0
				for id := range full {
					if m.items[id] != full[id] {
						d++
					}
				}
				complain("device differs from a full sync", "user", u, "missing/old", d, "extra", len(m.items)-len(full)+d)
				m.rev, m.items = f.Revision, full
			}
		}
	}
	var l []string
	for k, n := range errs {
		l = append(l, fmt.Sprintf("%6d %s", n, k))
	}
	sort.Strings(l)
	t.Logf("ok: %v", oks)
	if len(l) > 0 {
		t.Errorf("unexpected errors:\n%s", strings.Join(l, "\n"))
	}
	t.Logf("violations: %v", bad)
}
