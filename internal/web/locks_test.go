package web

import (
	"context"
	"testing"
	"time"
)

// Moving an item takes the vault row before the item, as a key rotation
// does: a move while the vault is being re-keyed waits instead of
// deadlocking with the rotation's item updates.
func TestMoveItemLockOrder(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin := e.setupAdmin()
	u, _ := e.st.UserByEmail(ctx, "admin@example.com")
	vid := admin.personal()
	id := newUUID()
	var rev revResp
	admin.must("PUT", "/api/items/"+id, putItemReq{VaultID: vid, Data: admin.sealItem(vid, id, map[string]any{"name": "x"})}, &rev)

	// a rotation in progress: the vault row locked, the items still to come
	tx, err := e.st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM vaults WHERE id=$1 FOR UPDATE`, vid); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := e.st.MoveItem(ctx, u.ID, id, vid, admin.sealItem(vid, id, map[string]any{"name": "moved"}), rev.Revision, nil)
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-done:
		t.Fatalf("the move did not wait for the vault: %v", err)
	default:
	}
	// the rotation re-seals the item: the move must not hold it
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := tx.Exec(short, `UPDATE items SET data=data WHERE id=$1`, id); err != nil {
		t.Fatalf("rotation blocked by the move: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("move after the rotation: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the move never finished")
	}
}
