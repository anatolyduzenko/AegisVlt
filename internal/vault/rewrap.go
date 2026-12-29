package vault

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

// MissingKeysError reports master keys that wrap stored data keys but are
// not loaded.
type MissingKeysError struct {
	KeyIDs []string // sorted
}

func (e MissingKeysError) Error() string {
	quoted := make([]string, len(e.KeyIDs))
	for i, id := range e.KeyIDs {
		quoted[i] = fmt.Sprintf("%q", id)
	}
	return "master keys in use but not loaded: " + strings.Join(quoted, ", ")
}

// CheckKeys returns MissingKeysError if the database refers to master keys
// that are not loaded.
func (v *Vault) CheckKeys(ctx context.Context) error {
	rows, err := v.pool.Query(ctx, `select distinct master_key_id from environments`)
	if err != nil {
		return fmt.Errorf("check master keys: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return fmt.Errorf("check master keys: %w", err)
	}
	missing := slices.DeleteFunc(ids, v.keys.Has)
	if len(missing) == 0 {
		return nil
	}
	slices.Sort(missing)
	return MissingKeysError{KeyIDs: missing}
}

// Rewrap wraps every data key that is not under the active master key with
// that key, and returns how many it changed. Secret values are not touched.
//
// Each environment has its own transaction, so an interrupted run keeps its
// progress and can be repeated. On an error, count holds what was done.
func (v *Vault) Rewrap(ctx context.Context) (count int, err error) {
	rows, err := v.pool.Query(ctx,
		`select id::text from environments where master_key_id <> $1 order by id`, v.keys.ActiveID())
	if err != nil {
		return 0, fmt.Errorf("rewrap data keys: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, fmt.Errorf("rewrap data keys: %w", err)
	}
	for _, id := range ids {
		changed, err := v.rewrapOne(ctx, id)
		if err != nil {
			return count, fmt.Errorf("rewrap data key of environment %s: %w", id, err)
		}
		if changed {
			count++
		}
	}
	return count, nil
}

// rewrapOne reports false if another run has already rewrapped the key.
func (v *Vault) rewrapOne(ctx context.Context, envID string) (changed bool, err error) {
	err = pgx.BeginFunc(ctx, v.pool, func(tx pgx.Tx) error {
		var old envelope.Wrapped
		if err := tx.QueryRow(ctx,
			`select master_key_id, data_key from environments where id = $1 for update`, envID).
			Scan(&old.KeyID, &old.Blob); err != nil {
			return err
		}
		if old.KeyID == v.keys.ActiveID() {
			return nil
		}
		dataKey, err := v.keys.Unwrap(old, envID)
		if err != nil {
			return err
		}
		wrapped, err := v.keys.Wrap(dataKey, envID)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx,
			`update environments set data_key = $2, master_key_id = $3 where id = $1`,
			envID, wrapped.Blob, wrapped.KeyID); err != nil {
			return err
		}
		changed = true
		return nil
	})
	return changed && err == nil, err
}
