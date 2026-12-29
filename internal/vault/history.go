package vault

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// VersionInfo describes one version of an environment, without values.
type VersionInfo struct {
	Version      int64
	Kind         string // "change" or "rollback"
	RolledBackTo *int64 // set for rollbacks only
	Changed      []string
	CreatedBy    string
	CreatedAt    time.Time
}

const selectHistory = `
	select v.version, v.kind, v.rolled_back_to,
	       array(select s.name from secret_entries s
	             where s.environment_id = v.environment_id and s.version = v.version
	             order by s.name collate "C"),
	       v.created_by, v.created_at
	from environment_versions v
	where v.environment_id = $1
	order by v.version desc`

// History returns all versions of an environment, newest first. Changed
// holds the names set or deleted in each version, sorted.
func (v *Vault) History(ctx context.Context, project, env string) ([]VersionInfo, error) {
	var history []VersionInfo
	err := pgx.BeginTxFunc(ctx, v.pool, readOnly, func(tx pgx.Tx) error {
		e, err := findEnvironment(ctx, tx, project, env)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, selectHistory, e.id)
		if err != nil {
			return err
		}
		history, err = pgx.CollectRows(rows, pgx.RowToStructByPos[VersionInfo])
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}
	return history, nil
}

// Rollback creates a new version with the content of an earlier one, and
// returns the new version's number. Names whose entry is the same in both
// get no new entry.
func (v *Vault) Rollback(ctx context.Context, project, env, actor string, to int64) (int64, error) {
	var version int64
	err := pgx.BeginFunc(ctx, v.pool, func(tx pgx.Tx) error {
		e, dataKey, err := v.openForWrite(ctx, tx, project, env)
		if err != nil {
			return err
		}
		if to < 1 || to > e.version {
			return invalidf("version %d does not exist", to)
		}
		if to == e.version {
			return invalidf("version %d is already the current version", to)
		}
		current, err := entriesAt(ctx, tx, e.id, e.version)
		if err != nil {
			return err
		}
		target, err := entriesAt(ctx, tx, e.id, to)
		if err != nil {
			return err
		}
		restore, remove := difference(current, target)
		// The version is part of the AAD, so old ciphertexts cannot be
		// copied: store seals the values again under the new version.
		values, err := decrypt(e, dataKey, restore)
		if err != nil {
			return err
		}
		version = e.version + 1
		return store(ctx, tx, e, dataKey, newVersion{
			number: version, kind: "rollback", rolledBackTo: &to, actor: actor,
			change: Change{Set: values, Delete: remove},
		})
	})
	if err != nil {
		return 0, fmt.Errorf("roll back: %w", err)
	}
	return version, nil
}

// difference returns what turns current into target: the target entries to
// restore, and the names to delete.
func difference(current, target []entry) (restore []entry, remove []string) {
	remaining := make(map[string]int64, len(current))
	for _, en := range current {
		remaining[en.Name] = en.Version
	}
	for _, en := range target {
		if version, ok := remaining[en.Name]; !ok || version != en.Version {
			restore = append(restore, en)
		}
		delete(remaining, en.Name)
	}
	for name := range remaining {
		remove = append(remove, name)
	}
	return restore, remove
}
