package vault

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

const (
	maxValueBytes = 64 << 10
	maxTotalBytes = 1 << 20
	maxSecrets    = 500
)

var secretName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,254}$`)

// Change sets and deletes secrets in one new version.
type Change struct {
	Set    map[string]string
	Delete []string
}

// SecretInfo is a secret's name and the version that last set it.
type SecretInfo struct {
	Name    string
	Version int64
}

// Bundle is the decrypted content of an environment at one version.
type Bundle struct {
	Version int64
	Secrets map[string]string
}

// environment is a row of environments, as needed to read its secrets.
type environment struct {
	id        string
	projectID string
	version   int64
	dataKey   envelope.Wrapped
}

func (e environment) secretID(name string, version int64) envelope.SecretID {
	return envelope.SecretID{ProjectID: e.projectID, EnvironmentID: e.id, Name: name, Version: version}
}

// entry is the newest value of a name at some version of an environment.
type entry struct {
	Name       string
	Version    int64
	Ciphertext []byte
}

var readOnly = pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}

// Apply stores a change as a new version and returns its number. Changes to
// one environment are serialized, so concurrent ones all survive.
func (v *Vault) Apply(ctx context.Context, project, env, actor string, c Change) (int64, error) {
	if err := c.validate(); err != nil {
		return 0, err
	}
	var version int64
	err := pgx.BeginFunc(ctx, v.pool, func(tx pgx.Tx) error {
		e, dataKey, err := v.openForWrite(ctx, tx, project, env)
		if err != nil {
			return err
		}
		entries, err := entriesAt(ctx, tx, e.id, e.version)
		if err != nil {
			return err
		}
		if err := c.checkResult(entries); err != nil {
			return err
		}
		version = e.version + 1
		return store(ctx, tx, e, dataKey, newVersion{number: version, kind: "change", actor: actor, change: c})
	})
	if err != nil {
		return 0, fmt.Errorf("apply change: %w", err)
	}
	return version, nil
}

// openForWrite locks an environment until the end of the transaction, and
// unwraps its data key.
func (v *Vault) openForWrite(ctx context.Context, tx pgx.Tx, project, env string) (environment, []byte, error) {
	e, err := lockEnvironment(ctx, tx, project, env)
	if err != nil {
		return environment{}, nil, err
	}
	dataKey, err := v.keys.Unwrap(e.dataKey, e.id)
	if err != nil {
		return environment{}, nil, fmt.Errorf("data key: %w", err)
	}
	return e, dataKey, nil
}

// ListSecrets returns the names in an environment, sorted, without values.
func (v *Vault) ListSecrets(ctx context.Context, project, env string) ([]SecretInfo, error) {
	_, entries, err := v.read(ctx, project, env)
	if err != nil {
		return nil, fmt.Errorf("list secrets: %w", err)
	}
	infos := make([]SecretInfo, 0, len(entries))
	for _, en := range entries {
		infos = append(infos, SecretInfo{Name: en.Name, Version: en.Version})
	}
	return infos, nil
}

// Fetch returns the decrypted current content of an environment.
func (v *Vault) Fetch(ctx context.Context, project, env string) (Bundle, error) {
	e, entries, err := v.read(ctx, project, env)
	if err != nil {
		return Bundle{}, fmt.Errorf("fetch secrets: %w", err)
	}
	dataKey, err := v.keys.Unwrap(e.dataKey, e.id)
	if err != nil {
		return Bundle{}, fmt.Errorf("fetch secrets: data key: %w", err)
	}
	secrets, err := decrypt(e, dataKey, entries)
	if err != nil {
		return Bundle{}, fmt.Errorf("fetch secrets: %w", err)
	}
	return Bundle{Version: e.version, Secrets: secrets}, nil
}

// read loads an environment and its current entries from one database
// snapshot.
func (v *Vault) read(ctx context.Context, project, env string) (e environment, entries []entry, err error) {
	err = pgx.BeginTxFunc(ctx, v.pool, readOnly, func(tx pgx.Tx) error {
		if e, err = findEnvironment(ctx, tx, project, env); err != nil {
			return err
		}
		entries, err = entriesAt(ctx, tx, e.id, e.version)
		return err
	})
	return e, entries, err
}

const selectEnvironment = `
	select e.id::text, e.project_id::text, e.current_version, e.master_key_id, e.data_key
	from environments e join projects p on p.id = e.project_id
	where p.name = $1 and e.name = $2`

func findEnvironment(ctx context.Context, tx pgx.Tx, project, env string) (environment, error) {
	return scanEnvironment(ctx, tx, selectEnvironment, project, env)
}

// lockEnvironment is findEnvironment for writers. It blocks until no other
// transaction holds the lock, and then sees that transaction's result.
func lockEnvironment(ctx context.Context, tx pgx.Tx, project, env string) (environment, error) {
	return scanEnvironment(ctx, tx, selectEnvironment+` for update of e`, project, env)
}

func scanEnvironment(ctx context.Context, tx pgx.Tx, sql, project, env string) (environment, error) {
	// No such name can exist, and Postgres rejects some of them, such as
	// names with a NUL byte.
	if !scopeName.MatchString(project) || !scopeName.MatchString(env) {
		return environment{}, fmt.Errorf("environment: %w", ErrNotFound)
	}
	var e environment
	err := tx.QueryRow(ctx, sql, project, env).
		Scan(&e.id, &e.projectID, &e.version, &e.dataKey.KeyID, &e.dataKey.Blob)
	if errors.Is(err, pgx.ErrNoRows) {
		return environment{}, fmt.Errorf("environment %s/%s: %w", project, env, ErrNotFound)
	}
	return e, err
}

// entriesAt returns the entries that make up an environment at a version,
// sorted by name: for each name the newest one up to that version, leaving
// out deleted names.
func entriesAt(ctx context.Context, tx pgx.Tx, envID string, version int64) ([]entry, error) {
	rows, err := tx.Query(ctx, `
		select name, version, ciphertext from (
			select distinct on (name) name, version, ciphertext
			from secret_entries
			where environment_id = $1 and version <= $2
			order by name, version desc
		) newest
		where ciphertext is not null
		order by name collate "C"`, envID, version)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[entry])
}

func decrypt(e environment, dataKey []byte, entries []entry) (map[string]string, error) {
	secrets := make(map[string]string, len(entries))
	for _, en := range entries {
		value, err := envelope.Open(dataKey, en.Ciphertext, e.secretID(en.Name, en.Version).AAD())
		if err != nil {
			return nil, fmt.Errorf("secret %s version %d: %w", en.Name, en.Version, err)
		}
		secrets[en.Name] = string(value)
	}
	return secrets, nil
}

// newVersion is a version about to be stored.
type newVersion struct {
	number       int64
	kind         string
	rolledBackTo *int64
	actor        string
	change       Change
}

// store writes a new version of an environment that the transaction has
// locked.
func store(ctx context.Context, tx pgx.Tx, e environment, dataKey []byte, n newVersion) error {
	const insertEntry = `insert into secret_entries (environment_id, name, version, ciphertext) values ($1, $2, $3, $4)`
	var batch pgx.Batch
	batch.Queue(`
		insert into environment_versions (environment_id, version, kind, rolled_back_to, created_by)
		values ($1, $2, $3, $4, $5)`, e.id, n.number, n.kind, n.rolledBackTo, n.actor)
	for name, value := range n.change.Set {
		blob, err := envelope.Seal(dataKey, []byte(value), e.secretID(name, n.number).AAD())
		if err != nil {
			return fmt.Errorf("secret %s: %w", name, err)
		}
		batch.Queue(insertEntry, e.id, name, n.number, blob)
	}
	for _, name := range n.change.Delete {
		batch.Queue(insertEntry, e.id, name, n.number, nil)
	}
	batch.Queue(`update environments set current_version = $2 where id = $1`, e.id, n.number)
	return tx.SendBatch(ctx, &batch).Close()
}

// validate checks everything that does not depend on the stored state.
func (c Change) validate() error {
	if len(c.Set) == 0 && len(c.Delete) == 0 {
		return invalidf("the change is empty")
	}
	// Sorted, so that the same input always gives the same error.
	for _, name := range slices.Sorted(maps.Keys(c.Set)) {
		if !secretName.MatchString(name) {
			return invalidf("secret name must match %s", secretName)
		}
		value := c.Set[name]
		switch {
		case len(value) > maxValueBytes:
			return invalidf("value of %s is longer than %d bytes", name, maxValueBytes)
		case !utf8.ValidString(value):
			return invalidf("value of %s is not valid UTF-8", name)
		case strings.ContainsRune(value, 0):
			return invalidf("value of %s contains a NUL byte", name)
		}
	}
	deleted := make(map[string]bool, len(c.Delete))
	for _, name := range c.Delete {
		if !secretName.MatchString(name) {
			return invalidf("secret name must match %s", secretName)
		}
		if _, ok := c.Set[name]; ok {
			return invalidf("%s is both set and deleted", name)
		}
		if deleted[name] {
			return invalidf("%s is deleted twice", name)
		}
		deleted[name] = true
	}
	return nil
}

// checkResult checks the state after the change against the limits.
//
// It takes the sizes from the ciphertexts and does not decrypt them, so that
// a damaged value can still be replaced or deleted.
func (c Change) checkResult(current []entry) error {
	sizes := make(map[string]int, len(current)+len(c.Set))
	for _, en := range current {
		sizes[en.Name] = max(0, len(en.Ciphertext)-envelope.Overhead)
	}
	for _, name := range c.Delete {
		if _, ok := sizes[name]; !ok {
			return invalidf("cannot delete %s: no such secret", name)
		}
		delete(sizes, name)
	}
	for name, value := range c.Set {
		sizes[name] = len(value)
	}
	if len(sizes) > maxSecrets {
		return invalidf("the environment would hold %d secrets, more than %d", len(sizes), maxSecrets)
	}
	total := 0
	for _, size := range sizes {
		total += size
	}
	if total > maxTotalBytes {
		return invalidf("the environment would hold %d bytes of values, more than %d", total, maxTotalBytes)
	}
	return nil
}
