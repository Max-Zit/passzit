package store

import (
	"bytes"
	"context"
	"testing"

	"github.com/max-zit/passzit/internal/testdb"
)

// What a restore must not bring back: tokens, open connect codes, emergency
// requests rejected and secret links opened after the backup.
func TestRestoreEnds(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	s, err := Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec(ctx, `INSERT INTO users(email, role, kdf, salt, auth_hash, wrapped_account_key, public_key, wrapped_private_key) VALUES ('a@x', 'admin', '{}', '', '', '', 'k1', ''), ('b@x', 'user', '{}', '', '', '', 'k2', '');
		INSERT INTO emergency_contacts(grantor_id, grantee_id, sealed_key, wait_days, requested_at, approved_at) VALUES (1, 2, 's', 7, now() - interval '8 days', now());
		INSERT INTO sends(id, owner_id, data, max_views, expires_at) VALUES ('x', 1, 'd', 1, now() + interval '1 day');
		INSERT INTO admin_tokens(name, token_hash, prefix, scopes, allowed_ips, created_by, created_at, expires_at) VALUES ('FullZit', 'h', 'pza_', '{read}', '{127.0.0.1}', 1, now(), now() + interval '1 year');
		INSERT INTO connections(origin, host, token_id, approved_by, created_at, updated_at) VALUES ('https://f', 'f', 1, 'a@x', now(), now());
		INSERT INTO service_users(connection_id, name, public_key, token_hash, created_at) VALUES (1, 'FullZit f', 'k3', $$`+hashServiceToken("pzs_test")+`$$, now());
		INSERT INTO invites(token_hash, email, role, created_by, created_at, expires_at) VALUES ('i', 'c@x', 'admin', 'a@x', now(), now() + interval '3 days');
		INSERT INTO approvals(action, summary, path, form, requested_by, requested_at) VALUES ('users.invite', 's', '/users/invite', '{}', 'a@x', now());
		INSERT INTO access_requests(user_id, asked_id, rights, hours, reason, created_at) VALUES (2, 1, 'manage', 24, 'r', now());
		INSERT INTO connect_codes(code_hash, approver, redirect_uri, origin, host, challenge, days, created_at, expires_at) VALUES ('c', 1, 'r', 'https://f', 'f', 'x', 1, now(), now() + interval '2 minutes')`); err != nil {
		t.Fatal(err)
	}
	if v, err := s.ServiceByToken(ctx, "pzs_test"); err != nil || v.Token.RevokedAt != nil {
		t.Fatalf("before: %v", err)
	}
	var buf bytes.Buffer
	if err := s.Dump(ctx, &buf); err != nil {
		t.Fatal(err)
	}
	if err := RestoreDump(ctx, url, &buf); err != nil {
		t.Fatal(err)
	}
	s.db.Reset()
	var open, sends, codes, conns int
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM emergency_contacts WHERE requested_at IS NOT NULL OR approved_at IS NOT NULL), (SELECT count(*) FROM sends), (SELECT count(*) FROM connect_codes), (SELECT count(*) FROM connections)`).
		Scan(&open, &sends, &codes, &conns); err != nil {
		t.Fatal(err)
	}
	if open != 0 || sends != 0 || codes != 0 || conns != 1 {
		t.Fatalf("after the restore: %d open requests, %d links, %d codes, %d connections", open, sends, codes, conns)
	}
	var invites, waiting int
	if err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM invites WHERE used_at IS NULL AND expires_at > now()), (SELECT count(*) FROM approvals WHERE status='pending') + (SELECT count(*) FROM access_requests WHERE status='pending')`).Scan(&invites, &waiting); err != nil || invites != 0 || waiting != 0 {
		t.Fatalf("after the restore: %d open invitations, %d waiting approvals, %v", invites, waiting, err)
	}
	if v, err := s.ServiceByToken(ctx, "pzs_test"); err != nil || v.Token.RevokedAt == nil {
		t.Fatalf("the service token came back: %v", err)
	}
}
