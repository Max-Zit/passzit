package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/testdb"
)

// The app an account had before 0.9.20 is taken over with its secret and its
// replay guard; ids given out after a restore are new ones.
func TestAuthenticatorMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := migrateTx(ctx, tx, 18); err != nil {
		t.Fatal(err)
	}
	s := &Store{}
	key := bytes.Repeat([]byte{7}, 32)
	if err := s.UseSecretKey(key); err != nil {
		t.Fatal(err)
	}
	sealed := s.box.seal("users.totp_secret", "JBSWY3DPEHPK3PXP")
	for _, u := range []struct {
		mail, secret string
		on           bool
	}{{"with@example.com", sealed, true}, {"without@example.com", "", false}, {"broken@example.com", "", true}} {
		if _, err := tx.Exec(ctx, `INSERT INTO users(email, role, kdf, salt, wrapped_account_key, public_key, wrapped_private_key, auth_hash, totp_enabled, totp_secret, totp_last_step, recovery_codes) VALUES($1,'user','{}','','','','','x',$2,$3,57,'{a,b}')`, u.mail, u.on, u.secret); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close(ctx)

	st, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UseSecretKey(key); err != nil {
		t.Fatal(err)
	}
	id := func(mail string) (id int64) {
		if err := st.db.QueryRow(ctx, `SELECT id FROM users WHERE email=$1`, mail).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	tf, err := st.GetTwoFactor(ctx, id("with@example.com"))
	if err != nil || !tf.Enabled || len(tf.Apps) != 1 || len(tf.Codes) != 2 {
		t.Fatalf("taken over: %+v %v", tf, err)
	}
	if a := tf.Apps[0]; a.Secret != "JBSWY3DPEHPK3PXP" || a.LastStep != 57 || a.CreatedAt != nil || a.LastUsedAt == nil || a.LastUsedAt.Unix() != 57*30 {
		t.Fatalf("taken over: %+v", a)
	}
	for _, m := range []string{"without@example.com", "broken@example.com"} {
		if tf, err := st.GetTwoFactor(ctx, id(m)); err != nil || tf.Enabled || len(tf.Apps) != 0 {
			t.Fatalf("%s: %+v %v", m, tf, err)
		}
	}
	// a restore: the next app gets an id of its own
	var dump bytes.Buffer
	if err := st.Dump(ctx, &dump); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := RestoreDump(ctx, url, &dump); err != nil {
		t.Fatal(err)
	}
	if st, err = Open(ctx, url); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UseSecretKey(key); err != nil {
		t.Fatal(err)
	}
	uid := id("with@example.com")
	if err := st.AddAuthenticator(ctx, uid, "", "Second", "JBSWY3DPEHPK3PXQ", 1); err != nil {
		t.Fatal(err)
	}
	if tf, err := st.GetTwoFactor(ctx, uid); err != nil || len(tf.Apps) != 2 || tf.Apps[0].ID == tf.Apps[1].ID {
		t.Fatalf("after the restore: %+v %v", tf, err)
	}
}
