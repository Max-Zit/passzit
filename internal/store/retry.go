package store

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// Lock order of changes, the same everywhere:
//
//	accounts (lockAdmins) → connections → groups (by id) → vaults (by id) →
//	items, memberships, users
//
// Two changes at once then wait for each other instead of blocking each
// other. Where the order cannot be kept (the rows of many users), PostgreSQL
// ends one of the two, and retryTx runs it again.

// retryTx runs a change that is one transaction again when the database
// ended it because of another one at the same time.
func retryTx(ctx context.Context, f func() error) error {
	for try := 1; ; try++ {
		err := f()
		var pe *pgconn.PgError
		if err == nil || try == 5 || !errors.As(err, &pe) || (pe.Code != "40P01" && pe.Code != "40001") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(try*10+rand.IntN(40)) * time.Millisecond): // #nosec G404 -- only spreads the retries
		}
	}
}
