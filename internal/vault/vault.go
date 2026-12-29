// Package vault stores projects, environments and encrypted, versioned
// secrets in Postgres.
package vault

import (
	"context"
	"errors"
	"fmt"
	"regexp"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

var (
	ErrNotFound = errors.New("not found")
	ErrExists   = errors.New("already exists")
)

// InvalidError reports input that breaks a rule. Reason is safe to show to
// the caller: it never repeats a value, nor a malformed name, which may hold
// a value by mistake (as in "DB_URL=hunter2").
type InvalidError struct {
	Reason string
}

func (e InvalidError) Error() string { return "invalid: " + e.Reason }

func invalidf(format string, args ...any) error {
	return InvalidError{Reason: fmt.Sprintf(format, args...)}
}

// uniqueViolation is the Postgres error code for a duplicate key.
const uniqueViolation = "23505"

var scopeName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Vault is safe for concurrent use.
type Vault struct {
	pool *pgxpool.Pool
	keys envelope.MasterKeys
}

func New(pool *pgxpool.Pool, keys envelope.MasterKeys) *Vault {
	return &Vault{pool: pool, keys: keys}
}

// ActiveKeyID returns the ID of the master key that wraps new data keys.
func (v *Vault) ActiveKeyID() string { return v.keys.ActiveID() }

// Project is a project with the names of its environments, sorted.
type Project struct {
	Name         string
	Environments []string
}

// CreateProject returns ErrExists if the name is taken.
func (v *Vault) CreateProject(ctx context.Context, name string) error {
	if !scopeName.MatchString(name) {
		return invalidf("project name must match %s", scopeName)
	}
	_, err := v.pool.Exec(ctx, `insert into projects (name) values ($1)`, name)
	if isUniqueViolation(err) {
		return fmt.Errorf("project %s: %w", name, ErrExists)
	}
	if err != nil {
		return fmt.Errorf("create project: %w", err)
	}
	return nil
}

// CreateEnvironment creates an environment at version 0 with its own data
// key. It returns ErrNotFound if the project does not exist, and ErrExists
// if the name is taken.
func (v *Vault) CreateEnvironment(ctx context.Context, project, env string) error {
	if !scopeName.MatchString(env) {
		return invalidf("environment name must match %s", scopeName)
	}
	if !scopeName.MatchString(project) {
		return fmt.Errorf("project: %w", ErrNotFound)
	}
	// The ID is needed before the insert, because the wrapped data key is
	// bound to it.
	var projectID, envID string
	err := v.pool.QueryRow(ctx,
		`select id::text, gen_random_uuid()::text from projects where name = $1`, project).Scan(&projectID, &envID)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("project %s: %w", project, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("create environment: %w", err)
	}
	dataKey, err := envelope.NewDataKey()
	if err != nil {
		return fmt.Errorf("create environment: %w", err)
	}
	wrapped, err := v.keys.Wrap(dataKey, envID)
	if err != nil {
		return fmt.Errorf("create environment: %w", err)
	}
	_, err = v.pool.Exec(ctx, `
		insert into environments (id, project_id, name, data_key, master_key_id)
		values ($1, $2, $3, $4, $5)`, envID, projectID, env, wrapped.Blob, wrapped.KeyID)
	if isUniqueViolation(err) {
		return fmt.Errorf("environment %s/%s: %w", project, env, ErrExists)
	}
	if err != nil {
		return fmt.Errorf("create environment: %w", err)
	}
	return nil
}

// ListProjects returns all projects, sorted by name.
func (v *Vault) ListProjects(ctx context.Context) ([]Project, error) {
	rows, err := v.pool.Query(ctx, `
		select p.name,
		       coalesce(array_agg(e.name order by e.name collate "C") filter (where e.id is not null), '{}')
		from projects p left join environments e on e.project_id = p.id
		group by p.id
		order by p.name collate "C"`)
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	projects, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Project])
	if err != nil {
		return nil, fmt.Errorf("list projects: %w", err)
	}
	return projects, nil
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == uniqueViolation
}
