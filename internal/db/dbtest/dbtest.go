// Package dbtest provides throwaway Postgres databases for tests.
package dbtest

import (
	"context"
	"fmt"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/anatolyduzenko/AegisVlt/internal/db"
)

const image = "postgres:17-alpine"

// template is a migrated database that each test's database is copied from.
const template = "aegisvlt_template"

var databases atomic.Int64

// server starts one container per test binary. Testcontainers' reaper
// removes it after the binary exits. It returns the URL of the postgres
// database, which is used only for creating others.
var server = sync.OnceValues(func() (string, error) {
	ctx := context.Background()
	container, err := postgres.Run(ctx, image, postgres.BasicWaitStrategies())
	if err != nil {
		return "", fmt.Errorf("start %s (is Docker running?): %w", image, err)
	}
	base, err := container.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		return "", err
	}
	admin, err := withDatabase(base, "postgres")
	if err != nil {
		return "", err
	}
	if err := execute(ctx, admin, "create database "+template); err != nil {
		return "", err
	}
	templateURL, err := withDatabase(base, template)
	if err != nil {
		return "", err
	}
	return admin, db.Migrate(ctx, templateURL)
})

// New returns a pool on a fresh, migrated database. The test fails if
// Docker is not available.
func New(t *testing.T) *pgxpool.Pool {
	t.Helper()
	admin, err := server()
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	name := fmt.Sprintf("test_%d", databases.Add(1))
	if err := execute(t.Context(), admin, "create database "+name+" template "+template); err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	target, err := withDatabase(admin, name)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	pool, err := db.Open(t.Context(), target)
	if err != nil {
		t.Fatalf("dbtest: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func execute(ctx context.Context, target, sql string) error {
	conn, err := pgx.Connect(ctx, target)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, sql)
	return err
}

func withDatabase(base, name string) (string, error) {
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = "/" + name
	return u.String(), nil
}
