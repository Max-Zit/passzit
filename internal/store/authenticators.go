package store

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
)

// MaxAuthenticators is how many authenticator apps an account may have. Each
// one adds a code that is right at a time, so the number stays small.
const MaxAuthenticators = 5

// ErrLastAuthenticator: the only app of an account cannot be removed.
var ErrLastAuthenticator = fmt.Errorf("the last authenticator app stays") // (the console says it in its own words)

// Authenticator is an authenticator app of an account: a TOTP secret with a
// replay guard of its own.
type Authenticator struct {
	ID         int64
	Name       string // "" for one set up at the sign-in and not named
	Secret     string // decrypted
	LastStep   int64
	CreatedAt  *time.Time // nil for one from before 0.9.20
	LastUsedAt *time.Time
}

func (s *Store) authenticators(ctx context.Context, userID int64) ([]Authenticator, error) {
	rows, err := s.db.Query(ctx, `SELECT id, name, secret, last_step, created_at, last_used_at FROM authenticators WHERE user_id=$1 ORDER BY id`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (Authenticator, error) {
		var a Authenticator
		var sealed string
		if err := r.Scan(&a.ID, &a.Name, &sealed, &a.LastStep, &a.CreatedAt, &a.LastUsedAt); err != nil {
			return a, err
		}
		var err error
		a.Secret, err = s.box.open("users.totp_secret", sealed)
		return a, err
	})
}

// FactorName is the name of an app or key as it is kept: 60 characters. It
// goes into mails and the audit log, so characters that are not seen but
// change how the rest reads (line breaks, writing direction) are left out.
func FactorName(name string) string {
	name = strings.Map(func(c rune) rune {
		if unicode.IsControl(c) || unicode.In(c, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return c
	}, name)
	r := []rune(strings.TrimSpace(name))
	return strings.TrimSpace(string(r[:min(len(r), 60)]))
}

// lockFactors locks the account against another change of its second factor.
// session is the sign-in that asks: one that ended meanwhile (a password
// change, a sign-out, a reset) changes nothing any more (ErrNotFound; "" =
// not checked).
func lockFactors(ctx context.Context, tx pgx.Tx, userID int64, session string) (totp bool, err error) {
	var live bool
	if err := tx.QueryRow(ctx, `SELECT totp_enabled FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, userID).Scan(&totp); err != nil {
		return false, notFound(err)
	}
	// (a statement of its own: it sees what ended while this one waited)
	if err := tx.QueryRow(ctx, `SELECT $2='' OR EXISTS (SELECT 1 FROM sessions WHERE token_hash=$2 AND user_id=$1 AND stage='full')`, userID, session).Scan(&live); err != nil {
		return false, err
	}
	if !live {
		return false, ErrNotFound
	}
	return totp, nil
}

// lockWaiting locks the account and refuses when its sign-in that waits for
// the second factor is over.
func lockWaiting(ctx context.Context, tx pgx.Tx, userID int64, session string) error {
	if err := tx.QueryRow(ctx, `SELECT id FROM users WHERE id=$1 AND NOT disabled FOR UPDATE`, userID).Scan(&userID); err != nil {
		return notFound(err)
	}
	var live bool // (a statement of its own, as in lockFactors)
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM sessions WHERE token_hash=$2 AND user_id=$1 AND stage='mfa')`, userID, session).Scan(&live); err != nil {
		return err
	}
	if !live {
		return ErrNotFound
	}
	return nil
}

// lockApps is lockFactors and counts the apps. An account without a second
// factor (reset by an administrator meanwhile) is ErrNotFound: it sets one up
// at the sign-in.
func lockApps(ctx context.Context, tx pgx.Tx, userID int64, session string) (int, error) {
	on, err := lockFactors(ctx, tx, userID, session)
	if err != nil {
		return 0, err
	}
	if !on {
		return 0, ErrNotFound
	}
	var n int
	err = tx.QueryRow(ctx, `SELECT count(*) FROM authenticators WHERE user_id=$1`, userID).Scan(&n)
	return n, err
}

// AddAuthenticator (ErrConflict: as many as possible already) adds a further app whose secret was confirmed by a code
// (step). The first one comes with EnableTOTP.
func (s *Store) AddAuthenticator(ctx context.Context, userID int64, session, name, secret string, step int64) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	n, err := lockApps(ctx, tx, userID, session)
	if err != nil {
		return err
	}
	if n >= MaxAuthenticators {
		return ErrConflict
	}
	if err := s.insertApp(ctx, tx, userID, name, secret, step); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func (s *Store) insertApp(ctx context.Context, tx pgx.Tx, userID int64, name, secret string, step int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO authenticators(user_id, name, secret, last_step, created_at) VALUES($1,$2,$3,$4,$5)`,
		userID, FactorName(name), s.box.seal("users.totp_secret", secret), step, s.now())
	return err
}

// RemoveAuthenticator removes an app, never the last one.
func (s *Store) RemoveAuthenticator(ctx context.Context, userID int64, session string, id int64) (name string, err error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	n, err := lockApps(ctx, tx, userID, session)
	if err != nil {
		return "", err
	}
	if err := tx.QueryRow(ctx, `DELETE FROM authenticators WHERE id=$1 AND user_id=$2 RETURNING name`, id, userID).Scan(&name); err != nil {
		return "", notFound(err)
	}
	if n <= 1 {
		return "", ErrLastAuthenticator // (rolled back)
	}
	return name, tx.Commit(ctx)
}

// RenameAuthenticator names an app.
func (s *Store) RenameAuthenticator(ctx context.Context, userID, id int64, name string) error {
	tag, err := s.db.Exec(ctx, `UPDATE authenticators SET name=$3 WHERE id=$1 AND user_id=$2`, id, userID, FactorName(name))
	if err == nil && tag.RowsAffected() == 0 {
		err = ErrNotFound
	}
	return err
}

// UseTOTPStep records the last accepted step of an app; it fails when another
// request used the same or a later step in the meantime (no replay), or when
// the app was removed.
func (s *Store) UseTOTPStep(ctx context.Context, userID, id, step int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE authenticators SET last_step=$3, last_used_at=$4 WHERE id=$1 AND user_id=$2 AND last_step<$3`, id, userID, step, s.now())
	return err == nil && tag.RowsAffected() == 1, err
}
