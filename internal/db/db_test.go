package db_test

import (
	"context"
	"strings"
	"testing"

	"github.com/anatolyduzenko/AegisVlt/internal/db"
	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
)

func TestCheckSchemaAcceptsMigrated(t *testing.T) {
	if err := db.CheckSchema(context.Background(), dbtest.New(t)); err != nil {
		t.Fatalf("CheckSchema: %v", err)
	}
}

func TestCheckSchemaRejectsOldSchema(t *testing.T) {
	tests := map[string]string{
		"never migrated":    "drop table goose_db_version",
		"migration missing": "delete from goose_db_version where version_id > 0",
	}
	for name, sql := range tests {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			pool := dbtest.New(t)
			if _, err := pool.Exec(ctx, sql); err != nil {
				t.Fatalf("Exec: %v", err)
			}
			err := db.CheckSchema(ctx, pool)
			if err == nil || !strings.Contains(err.Error(), "aegisvlt-server migrate") {
				t.Fatalf("err = %v, want one that says to run the migration", err)
			}
		})
	}
}

func TestMigrateIsRepeatable(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t) // already migrated once
	if err := db.Migrate(ctx, pool.Config().ConnString()); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	if err := db.CheckSchema(ctx, pool); err != nil {
		t.Fatalf("CheckSchema: %v", err)
	}
}

func TestOpenErrorDoesNotLeakPassword(t *testing.T) {
	for _, url := range []string{
		"postgres://u:hunter2@127.0.0.1:1/x?connect_timeout=2",
		"postgres://u:hunter2@127.0.0.1:notaport/x",
	} {
		_, err := db.Open(context.Background(), url)
		if err == nil {
			t.Fatal("Open succeeded without a server")
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Fatalf("error repeats the password: %v", err)
		}
	}
}
