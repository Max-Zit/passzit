package store

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/passzit/internal/auth"
)

// AdminTokenPrefix starts every admin API token. Device tokens start with
// pzd_; the two kinds never stand in for each other.
const AdminTokenPrefix = "pza_"

// AdminToken is a token for the admin API (/api/v1/). It reads metadata
// only: it is no session and never opens a vault.
type AdminToken struct {
	ID         int64
	Name       string
	Prefix     string
	Scopes     []string
	AllowedIPs []string
	CreatedBy  int64
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt *time.Time
	LastUsedIP string
	RevokedAt  *time.Time
	// Owner is the e-mail address of the administrator who made it;
	// OwnerActive: that account is still an enabled administrator.
	Owner       string
	OwnerActive bool
}

// Expired tells whether the token is past its end.
func (t *AdminToken) Expired(now time.Time) bool { return !now.Before(t.ExpiresAt) }

func hashAdminToken(tok string) string { return auth.HashToken("admin-token", tok) }

// #nosec G101 -- column names, not a credential
const adminTokenCols = `t.id, t.name, t.prefix, t.scopes, t.allowed_ips, t.created_by, t.created_at, t.expires_at, t.last_used_at, t.last_used_ip, t.revoked_at,
	u.email, (u.role='admin' AND NOT u.disabled)`

func scanAdminToken(row pgx.Row) (*AdminToken, error) {
	t := &AdminToken{}
	err := row.Scan(&t.ID, &t.Name, &t.Prefix, &t.Scopes, &t.AllowedIPs, &t.CreatedBy, &t.CreatedAt, &t.ExpiresAt, &t.LastUsedAt, &t.LastUsedIP, &t.RevokedAt,
		&t.Owner, &t.OwnerActive)
	return t, err
}

// CreateAdminToken stores a new token and returns it; only its hash is kept.
func (s *Store) CreateAdminToken(ctx context.Context, t AdminToken) (string, *AdminToken, error) {
	if strings.TrimSpace(t.Name) == "" || len(t.Scopes) == 0 || len(t.AllowedIPs) == 0 || t.CreatedBy == 0 || t.ExpiresAt.IsZero() {
		return "", nil, fmt.Errorf("admin token: name, scopes, addresses, creator and expiry are required")
	}
	tok := AdminTokenPrefix + auth.RandomToken(32)
	t.Prefix = tok[:len(AdminTokenPrefix)+6]
	t.CreatedAt = s.now()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", nil, err
	}
	defer tx.Rollback(ctx)
	// the maker must still be an enabled administrator; the row lock orders
	// this against a demotion, which revokes the tokens it finds
	var one int
	if err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id=$1 AND role='admin' AND NOT disabled FOR SHARE`, t.CreatedBy).Scan(&one); err != nil {
		return "", nil, notFound(err)
	}
	err = tx.QueryRow(ctx, `INSERT INTO admin_tokens(name, token_hash, prefix, scopes, allowed_ips, created_by, created_at, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
		t.Name, hashAdminToken(tok), t.Prefix, t.Scopes, t.AllowedIPs, t.CreatedBy, t.CreatedAt, t.ExpiresAt).Scan(&t.ID)
	if err != nil {
		return "", nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", nil, err
	}
	return tok, &t, nil
}

// AdminTokens lists all tokens, newest first.
func (s *Store) AdminTokens(ctx context.Context) ([]AdminToken, error) {
	rows, err := s.db.Query(ctx, `SELECT `+adminTokenCols+` FROM admin_tokens t JOIN users u ON u.id=t.created_by ORDER BY t.id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AdminToken
	for rows.Next() {
		t, err := scanAdminToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// AdminTokenByToken finds a token by its value, also a revoked or expired
// one (the caller tells them apart); an unknown token is ErrNotFound.
func (s *Store) AdminTokenByToken(ctx context.Context, tok string) (*AdminToken, error) {
	if !strings.HasPrefix(tok, AdminTokenPrefix) {
		return nil, ErrNotFound
	}
	t, err := scanAdminToken(s.db.QueryRow(ctx, `SELECT `+adminTokenCols+` FROM admin_tokens t JOIN users u ON u.id=t.created_by WHERE t.token_hash=$1`, hashAdminToken(tok)))
	if err != nil {
		return nil, notFound(err)
	}
	return t, nil
}

// RevokeAdminToken ends a token; a revoked token stays in the list. An
// unknown or already revoked token is ErrNotFound.
func (s *Store) RevokeAdminToken(ctx context.Context, id int64) (*AdminToken, error) {
	t, err := scanAdminToken(s.db.QueryRow(ctx, `WITH r AS (UPDATE admin_tokens SET revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL RETURNING *)
		SELECT `+adminTokenCols+` FROM r t JOIN users u ON u.id=t.created_by`, id, s.now()))
	if err != nil {
		return nil, notFound(err)
	}
	return t, nil
}

// RevokeAdminTokensOf ends every open token a user made: after a 2FA
// reset, a new master password or a recovery the account may have been
// in other hands, and a token made then must not keep working.
func (s *Store) RevokeAdminTokensOf(ctx context.Context, userID int64) (int64, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err := lockConnections(ctx, tx); err != nil {
		return 0, err
	}
	n, err := endTokensOf(ctx, tx, userID, s.now())
	if err != nil {
		return 0, err
	}
	return n, tx.Commit(ctx)
}

// endTokensOf revokes the tokens a user made and forgets the open codes
// for a FullZit connection the user allowed (under lockConnections, so an
// exchange comes before or after).
func endTokensOf(ctx context.Context, tx pgx.Tx, userID int64, now time.Time) (int64, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM connect_codes WHERE approver=$1`, userID); err != nil {
		return 0, err
	}
	tag, err := tx.Exec(ctx, `UPDATE admin_tokens SET revoked_at=$2 WHERE created_by=$1 AND revoked_at IS NULL`, userID, now)
	return tag.RowsAffected(), err
}

// DeleteAdminToken removes a revoked or expired token from the list and
// returns its prefix.
func (s *Store) DeleteAdminToken(ctx context.Context, id int64) (string, error) {
	var prefix string
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if err := lockConnections(ctx, tx); err != nil {
		return "", err
	}
	if err := tx.QueryRow(ctx, `DELETE FROM admin_tokens WHERE id=$1 AND (revoked_at IS NOT NULL OR expires_at <= $2) RETURNING prefix`, id, s.now()).Scan(&prefix); err != nil {
		return "", notFound(err)
	}
	return prefix, tx.Commit(ctx)
}

// TouchAdminToken records the last use (at most once a minute).
func (s *Store) TouchAdminToken(ctx context.Context, t *AdminToken, ip string) error {
	now := s.now()
	if t.LastUsedAt != nil && now.Sub(*t.LastUsedAt) < time.Minute && t.LastUsedIP == ip {
		return nil
	}
	_, err := s.db.Exec(ctx, `UPDATE admin_tokens SET last_used_at=$2, last_used_ip=$3 WHERE id=$1`, t.ID, now, ip)
	return err
}

// ---- instance identity and summary for the admin API

const settingInstanceID = "instance_id"

// InstanceID is the identity of this PassZit installation: made once, kept
// in the settings, so a console backup and its restore keep it. It is
// created on first use and not by a migration: a restore copies the
// settings table into freshly migrated tables, and a row made there would
// collide with the one from the backup.
func (s *Store) InstanceID(ctx context.Context) (string, error) {
	var id string
	if err := s.GetSetting(ctx, settingInstanceID, &id); err != nil {
		return "", err
	}
	if id != "" {
		return id, nil
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO settings(key, value) VALUES($1, to_jsonb(gen_random_uuid()::text)) ON CONFLICT (key) DO NOTHING`, settingInstanceID); err != nil {
		return "", err
	}
	err := s.GetSetting(ctx, settingInstanceID, &id)
	return id, err
}

// UserSummary are counts only: no addresses or names.
type UserSummary struct {
	Total          int `json:"total"`
	Disabled       int `json:"disabled"`
	Without2FA     int `json:"without_2fa"`
	Admins         int `json:"admins"`
	PendingInvites int `json:"pending_invites"`
}

// Summary counts the accounts and the open invitations.
func (s *Store) Summary(ctx context.Context) (UserSummary, error) {
	var x UserSummary
	err := s.db.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE disabled), count(*) FILTER (WHERE NOT disabled AND NOT totp_enabled),
		count(*) FILTER (WHERE role='admin' AND NOT disabled),
		(SELECT count(*) FROM invites WHERE used_at IS NULL AND expires_at > $1) FROM users`, s.now()).
		Scan(&x.Total, &x.Disabled, &x.Without2FA, &x.Admins, &x.PendingInvites)
	return x, err
}
