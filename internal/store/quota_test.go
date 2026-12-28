package store

import (
	"context"
	"errors"
	"testing"

	"github.com/max-zit/passzit/internal/testdb"
)

// Item data has a limit per user, over the own vault and the shared vaults
// they made; what makes an item smaller always goes.
func TestItemQuota(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const limit = 2000
	s.SetItemQuota(func(context.Context) int64 { return limit })
	var u [2]int64
	for i, m := range []string{"a@example.com", "b@example.com"} {
		if err := s.db.QueryRow(ctx, `INSERT INTO users(email, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key) VALUES($1,'user','{}','s','h','w','p','w') RETURNING id`, m).Scan(&u[i]); err != nil {
			t.Fatal(err)
		}
	}
	size := func(n int) string { // n characters that look sealed
		b := []byte(tagSeal(1))
		for len(b) < n {
			b = append(b, 'A')
		}
		return string(b[:n])
	}
	v1, v2 := newUUID(), newUUID()
	for _, v := range []string{v1, v2} {
		if err := s.CreateVault(ctx, u[0], v, tagSeal(1), tagSealTo(1)); err != nil {
			t.Fatal(err)
		}
	}
	one := 1
	if _, err := s.PutMember(ctx, u[0], "a", v1, MemberChange{UserID: u[1], WrappedKey: tagSealTo(1), Rights: "edit", KeyVersion: &one}); err != nil {
		t.Fatal(err)
	}
	a, b := newUUID(), newUUID()
	rev, err := s.PutItem(ctx, u[0], a, v1, size(1200), 0, &one)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutItem(ctx, u[0], b, v2, size(1000), 0, &one); !errors.Is(err, ErrItemQuota) {
		t.Fatalf("a second vault of the same user: %v", err)
	}
	if _, err := s.PutItem(ctx, u[1], b, v1, size(1000), 0, &one); !errors.Is(err, ErrItemQuota) {
		t.Fatalf("a member of the vault: %v", err)
	}
	if _, err := s.PutItems(ctx, u[0], []NewItem{{ID: b, VaultID: v2, Data: size(500)}, {ID: newUUID(), VaultID: v2, Data: size(500)}}); !errors.Is(err, ErrItemQuota) {
		t.Fatalf("a batch: %v", err)
	}
	if _, err := s.PutItem(ctx, u[0], a, v1, size(2400), rev, &one); !errors.Is(err, ErrItemQuota) {
		t.Fatalf("a growing item: %v", err)
	}
	// others cannot use up the own vault of who made the shared one, nor a
	// vault they left
	own := newUUID()
	if _, err := s.db.Exec(ctx, `WITH v AS (INSERT INTO vaults(id, kind, owner_id) VALUES($1,'personal',$2) RETURNING id) INSERT INTO vault_members(vault_id, user_id, rights, wrapped_key) SELECT id, $2, 'manage', 'k' FROM v`, own, u[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutItem(ctx, u[0], newUUID(), own, size(1500), 0, &one); err != nil {
		t.Fatalf("the own vault: %v", err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE vaults SET created_by=NULL WHERE id=$1`, v2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutItem(ctx, u[0], newUUID(), v2, size(1000), 0, &one); err != nil {
		t.Fatalf("a vault without its maker: %v", err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE vaults SET created_by=$2 WHERE id=$1`, v2, u[0]); err != nil {
		t.Fatal(err)
	}
	s.SetItemQuota(func(context.Context) int64 { return 100 }) // lowered below what is there
	if rev, err = s.PutItem(ctx, u[0], a, v1, size(1100), rev, &one); err != nil {
		t.Fatalf("a shrinking item: %v", err)
	}
	if _, _, err := s.MoveItem(ctx, u[0], a, v2, size(1100), rev, &one); err != nil {
		t.Fatalf("a move between vaults of the same user: %v", err)
	}
	s.SetItemQuota(func(context.Context) int64 { return limit })
	// who makes a vault, fills it and leaves it does not get new room
	if _, err := s.db.Exec(ctx, `UPDATE vault_members SET rights='manage' WHERE vault_id=$1`, v2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutMember(ctx, u[0], "a", v2, MemberChange{UserID: u[1], WrappedKey: tagSealTo(1), Rights: "manage", KeyVersion: &one}); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, u[0], v2, u[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `UPDATE vaults SET needs_rotation=false WHERE id=$1`, v2); err != nil {
		t.Fatal(err)
	}
	v3 := newUUID()
	if err := s.CreateVault(ctx, u[0], v3, tagSeal(1), tagSealTo(1)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutItem(ctx, u[0], newUUID(), v3, size(1000), 0, &one); !errors.Is(err, ErrItemQuota) {
		t.Fatalf("a new vault after leaving a full one: %v", err)
	}
	// what the others put into a vault the maker left does not count for the maker
	if _, err := s.db.Exec(ctx, `UPDATE vaults SET maker_left_bytes=100 WHERE id=$1`, v2); err != nil {
		t.Fatal(err)
	}
	if _, err := s.PutItem(ctx, u[0], newUUID(), v3, size(1000), 0, &one); err != nil {
		t.Fatalf("held up by what others added: %v", err)
	}
	// the people left in it are not held up by that
	if _, err := s.PutItem(ctx, u[1], newUUID(), v1, size(700), 0, &one); err != nil {
		t.Fatalf("a member of the vault that was left: %v", err)
	}
}
