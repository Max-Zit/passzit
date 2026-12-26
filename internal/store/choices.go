package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// CredChoices returns the user's sealed list of remembered credentials.
func (s *Store) CredChoices(ctx context.Context, userID int64) (data string, rev int64, err error) {
	err = s.db.QueryRow(ctx, `SELECT cred_choices, cred_choices_rev FROM users WHERE id=$1`, userID).Scan(&data, &rev)
	return data, rev, notFound(err)
}

// SetCredChoices replaces the list. base is the revision the change was made
// on; when the list changed since, the answer is ErrStale.
func (s *Store) SetCredChoices(ctx context.Context, userID int64, data string, base int64) (rev int64, err error) {
	if !SealedOK(data, 256<<10) {
		return 0, errors.New("invalid data")
	}
	err = s.db.QueryRow(ctx, `UPDATE users SET cred_choices=$2, cred_choices_rev=cred_choices_rev+1 WHERE id=$1 AND cred_choices_rev=$3 RETURNING cred_choices_rev`, userID, data, base).Scan(&rev)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrStale
	}
	return rev, err
}
