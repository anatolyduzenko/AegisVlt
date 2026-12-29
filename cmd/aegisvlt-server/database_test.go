package main

import (
	"testing"

	"github.com/anatolyduzenko/AegisVlt/internal/db"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

// createEnvironment stores a data key under the configured master key.
func createEnvironment(t *testing.T, env map[string]string) {
	t.Helper()
	pool, err := db.Open(t.Context(), env["AEGISVLT_DATABASE_URL"])
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()
	keys, err := envelope.LoadKeyFile(env["AEGISVLT_MASTER_KEY_FILE"])
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	v := vault.New(pool, keys)
	if err := v.CreateProject(t.Context(), "shop"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := v.CreateEnvironment(t.Context(), "shop", "prod"); err != nil {
		t.Fatalf("CreateEnvironment: %v", err)
	}
}

func execSQL(t *testing.T, env map[string]string, sql string) {
	t.Helper()
	pool, err := db.Open(t.Context(), env["AEGISVLT_DATABASE_URL"])
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(t.Context(), sql); err != nil {
		t.Fatalf("Exec: %v", err)
	}
}
