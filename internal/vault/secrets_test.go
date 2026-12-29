package vault

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

func newKeys(t *testing.T) envelope.MasterKeys {
	t.Helper()
	line, err := envelope.GenerateKeyLine()
	if err != nil {
		t.Fatalf("GenerateKeyLine: %v", err)
	}
	return loadKeys(t, line)
}

func loadKeys(t *testing.T, lines ...string) envelope.MasterKeys {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	keys, err := envelope.LoadKeyFile(path)
	if err != nil {
		t.Fatalf("LoadKeyFile: %v", err)
	}
	return keys
}

// newVault returns a vault on a fresh database, with project "shop" and
// environment "prod".
func newVault(t *testing.T) (*Vault, *pgxpool.Pool) {
	t.Helper()
	pool := dbtest.New(t)
	v := New(pool, newKeys(t))
	if err := v.CreateProject(t.Context(), "shop"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := v.CreateEnvironment(t.Context(), "shop", "prod"); err != nil {
		t.Fatalf("CreateEnvironment: %v", err)
	}
	return v, pool
}

func mustApply(t *testing.T, v *Vault, c Change) int64 {
	t.Helper()
	version, err := v.Apply(t.Context(), "shop", "prod", "alice", c)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	return version
}

func requireBundle(t *testing.T, v *Vault, version int64, secrets map[string]string) {
	t.Helper()
	got, err := v.Fetch(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.Version != version || !maps.Equal(got.Secrets, secrets) {
		t.Fatalf("Fetch = version %d with %d secrets, want version %d with %d secrets and equal values",
			got.Version, len(got.Secrets), version, len(secrets))
	}
}

func requireInvalid(t *testing.T, err error) InvalidError {
	t.Helper()
	var invalid InvalidError
	if !errors.As(err, &invalid) {
		t.Fatalf("err = %v, want InvalidError", err)
	}
	return invalid
}

func TestApplyThenFetch(t *testing.T) {
	v, _ := newVault(t)
	if got := mustApply(t, v, Change{Set: map[string]string{"A": "1", "B": "2"}}); got != 1 {
		t.Fatalf("first version = %d, want 1", got)
	}
	if got := mustApply(t, v, Change{Set: map[string]string{"A": "3"}, Delete: []string{"B"}}); got != 2 {
		t.Fatalf("second version = %d, want 2", got)
	}
	requireBundle(t, v, 2, map[string]string{"A": "3"})
}

func TestValuesSurviveByteForByte(t *testing.T) {
	v, _ := newVault(t)
	want := map[string]string{
		"EMPTY":   "",
		"UNICODE": "пароль 🔑",
		"PEM":     "-----BEGIN KEY-----\nabc\r\n-----END KEY-----\n",
		"LARGEST": strings.Repeat("x", 64*1024),
	}
	mustApply(t, v, Change{Set: want})
	requireBundle(t, v, 1, want)
}

func TestFetchUnknownEnvironment(t *testing.T) {
	v, _ := newVault(t)
	for _, target := range [][2]string{{"shop", "dev"}, {"nope", "prod"}, {"shop", "a\x00b"}} {
		if _, err := v.Fetch(t.Context(), target[0], target[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("Fetch(%q): err = %v, want ErrNotFound", target, err)
		}
		if _, err := v.ListSecrets(t.Context(), target[0], target[1]); !errors.Is(err, ErrNotFound) {
			t.Errorf("ListSecrets(%q): err = %v, want ErrNotFound", target, err)
		}
		_, err := v.Apply(t.Context(), target[0], target[1], "alice", Change{Set: map[string]string{"A": "1"}})
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("Apply(%q): err = %v, want ErrNotFound", target, err)
		}
	}
}

func TestEmptyEnvironmentFetch(t *testing.T) {
	v, _ := newVault(t)
	requireBundle(t, v, 0, map[string]string{})
	got, err := v.Fetch(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.Secrets == nil {
		t.Fatal("Secrets is nil, want an empty map")
	}
}

func TestApplyRejectsInvalid(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"KEEP": "1"}})
	set := func(name, value string) Change { return Change{Set: map[string]string{name: value}} }
	tests := map[string]Change{
		"leading digit":   set("1ABC", "x"),
		"dash":            set("A-B", "x"),
		"empty name":      set("", "x"),
		"long name":       set(strings.Repeat("A", 256), "x"),
		"trailing line":   set("A\n", "x"),
		"NUL in value":    set("A", "x\x00y"),
		"invalid UTF-8":   set("A", "\xff"),
		"value too long":  set("A", strings.Repeat("x", 64*1024+1)),
		"empty change":    {},
		"set and delete":  {Set: map[string]string{"KEEP": "2"}, Delete: []string{"KEEP"}},
		"deleted twice":   {Delete: []string{"KEEP", "KEEP"}},
		"bad delete name": {Delete: []string{"A-B"}},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := v.Apply(t.Context(), "shop", "prod", "alice", change)
			requireInvalid(t, err)
			requireBundle(t, v, 1, map[string]string{"KEEP": "1"})
		})
	}
}

// A name such as "DB_URL=hunter2" is a likely typing mistake, so an invalid
// name may hold a value.
func TestInvalidErrorsDoNotLeakValues(t *testing.T) {
	v, _ := newVault(t)
	for _, change := range []Change{
		{Set: map[string]string{"DB_URL=hunter2": "x"}},
		{Delete: []string{"DB_URL=hunter2"}},
		{Set: map[string]string{"DB_URL": "hunter2\x00"}},
	} {
		_, err := v.Apply(t.Context(), "shop", "prod", "alice", change)
		requireInvalid(t, err)
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("error repeats the value: %v", err)
		}
	}
}

func TestApplyLimitsSecretCount(t *testing.T) {
	v, _ := newVault(t)
	full := make(map[string]string)
	for i := range 500 {
		full[fmt.Sprintf("S%d", i)] = "x"
	}
	mustApply(t, v, Change{Set: full})

	_, err := v.Apply(t.Context(), "shop", "prod", "alice", Change{Set: map[string]string{"ONE_MORE": "x"}})
	requireInvalid(t, err)
	// Replacing one name with another stays within the limit.
	mustApply(t, v, Change{Set: map[string]string{"ONE_MORE": "x"}, Delete: []string{"S0"}})
}

func TestApplyLimitsTotalSize(t *testing.T) {
	v, _ := newVault(t)
	full := make(map[string]string)
	for i := range 16 {
		full[fmt.Sprintf("S%d", i)] = strings.Repeat("x", 64*1024)
	}
	mustApply(t, v, Change{Set: full}) // exactly 1 MiB

	_, err := v.Apply(t.Context(), "shop", "prod", "alice", Change{Set: map[string]string{"ONE_MORE": "x"}})
	requireInvalid(t, err)
	// Overwritten and deleted values no longer count.
	mustApply(t, v, Change{Set: map[string]string{"ONE_MORE": "x", "S1": ""}})
	mustApply(t, v, Change{Set: map[string]string{"S1": strings.Repeat("x", 64*1024)}, Delete: []string{"S0"}})
}

func TestApplyIsAtomic(t *testing.T) {
	v, _ := newVault(t)
	_, err := v.Apply(t.Context(), "shop", "prod", "alice",
		Change{Set: map[string]string{"GOOD": "1", "NOT-GOOD": "2"}})
	requireInvalid(t, err)
	requireBundle(t, v, 0, map[string]string{})
}

func TestDeleteUnknownName(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"GONE": "1"}})
	mustApply(t, v, Change{Delete: []string{"GONE"}})
	for _, name := range []string{"NEVER_SET", "GONE"} {
		_, err := v.Apply(t.Context(), "shop", "prod", "alice", Change{Delete: []string{name}})
		if invalid := requireInvalid(t, err); !strings.Contains(invalid.Reason, name) {
			t.Errorf("reason %q does not name %s", invalid.Reason, name)
		}
	}
	requireBundle(t, v, 2, map[string]string{})
}

func TestConcurrentApplyKeepsBoth(t *testing.T) {
	v, _ := newVault(t)
	const writers = 20
	want := make(map[string]string)
	errs := make([]error, writers)
	var wg sync.WaitGroup
	for i := range writers {
		name := fmt.Sprintf("S%d", i)
		want[name] = name
		wg.Go(func() {
			_, errs[i] = v.Apply(t.Context(), "shop", "prod", "alice", Change{Set: map[string]string{name: name}})
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	requireBundle(t, v, writers, want)
}

func TestSwappedRowsDoNotDecrypt(t *testing.T) {
	v, pool := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1", "B": "2"}})
	tag, err := pool.Exec(t.Context(), `
		update secret_entries e set ciphertext = o.ciphertext
		from secret_entries o
		where o.environment_id = e.environment_id and o.version = e.version and o.name <> e.name`)
	if err != nil {
		t.Fatalf("swap: %v", err)
	}
	if tag.RowsAffected() != 2 {
		t.Fatalf("swapped %d rows, want 2", tag.RowsAffected())
	}
	if _, err := v.Fetch(t.Context(), "shop", "prod"); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}

func TestDatabaseHoldsNoPlaintext(t *testing.T) {
	const canary = "PLAINTEXT-CANARY-7f3a"
	v, pool := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"CANARY_NAME": canary}})
	mustApply(t, v, Change{Set: map[string]string{"CANARY_NAME": canary, "OTHER": canary}})
	mustApply(t, v, Change{Delete: []string{"CANARY_NAME"}})

	dump := dumpDatabase(t, pool)
	// The dump must really cover the stored rows, or the check proves nothing.
	if !strings.Contains(dump, "CANARY_NAME") {
		t.Fatal("dump does not hold the secret's name")
	}
	// Postgres prints bytea as hex, so a raw value in a bytea column shows up
	// in hex.
	for form, text := range map[string]string{
		"raw":    canary,
		"hex":    hex.EncodeToString([]byte(canary)),
		"base64": base64.StdEncoding.EncodeToString([]byte(canary)),
		"hex of base64": hex.EncodeToString(
			[]byte(base64.StdEncoding.EncodeToString([]byte(canary)))),
	} {
		if strings.Contains(dump, text) {
			t.Errorf("database holds the value as %s", form)
		}
	}
}

// dumpDatabase returns every row of every table as text.
func dumpDatabase(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	rows, err := pool.Query(t.Context(), `select tablename::text from pg_tables where schemaname = 'public'`)
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("list tables: %v", err)
	}
	var dump strings.Builder
	for _, table := range tables {
		rows, err := pool.Query(t.Context(), `select t::text from `+pgx.Identifier{table}.Sanitize()+` t`)
		if err != nil {
			t.Fatalf("dump %s: %v", table, err)
		}
		lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatalf("dump %s: %v", table, err)
		}
		dump.WriteString(strings.Join(lines, "\n"))
	}
	return dump.String()
}

func TestListSecrets(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"b": "1", "A": "1", "GONE": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"b": "2"}, Delete: []string{"GONE"}})
	got, err := v.ListSecrets(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if want := []SecretInfo{{"A", 1}, {"b", 2}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ListSecrets = %v, want %v", got, want)
	}
}

func TestListProjects(t *testing.T) {
	v, _ := newVault(t)
	if err := v.CreateEnvironment(t.Context(), "shop", "dev"); err != nil {
		t.Fatalf("CreateEnvironment: %v", err)
	}
	if err := v.CreateProject(t.Context(), "blog"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	got, err := v.ListProjects(t.Context())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	want := []Project{{"blog", []string{}}, {"shop", []string{"dev", "prod"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ListProjects = %v, want %v", got, want)
	}
}

func TestCreateRejects(t *testing.T) {
	v, _ := newVault(t)
	if err := v.CreateProject(t.Context(), "shop"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate project: err = %v, want ErrExists", err)
	}
	if err := v.CreateEnvironment(t.Context(), "shop", "prod"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate environment: err = %v, want ErrExists", err)
	}
	if err := v.CreateEnvironment(t.Context(), "nope", "prod"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown project: err = %v, want ErrNotFound", err)
	}
	for _, name := range []string{"", "-a", "Shop", "a_b", "a\n", strings.Repeat("a", 64)} {
		requireInvalid(t, v.CreateProject(context.Background(), name))
		requireInvalid(t, v.CreateEnvironment(context.Background(), "shop", name))
	}
}

// A damaged value must not block the change that repairs it.
func TestApplyRepairsDamagedValue(t *testing.T) {
	for name, damage := range map[string]string{"short": `'\x00'`, "changed": `set_byte(ciphertext, 0, get_byte(ciphertext, 0) # 1)`} {
		for repair, change := range map[string]Change{
			"set":    {Set: map[string]string{"A": "new"}},
			"delete": {Delete: []string{"A"}},
		} {
			t.Run(name+" "+repair, func(t *testing.T) {
				v, pool := newVault(t)
				mustApply(t, v, Change{Set: map[string]string{"A": "1", "B": "2"}})
				if _, err := pool.Exec(t.Context(), `update secret_entries set ciphertext = `+damage+` where name = 'A'`); err != nil {
					t.Fatalf("damage: %v", err)
				}
				if _, err := v.Fetch(t.Context(), "shop", "prod"); !errors.Is(err, envelope.ErrDecrypt) {
					t.Fatalf("Fetch: err = %v, want ErrDecrypt", err)
				}
				mustApply(t, v, change)
				want := map[string]string{"B": "2"}
				maps.Copy(want, change.Set)
				requireBundle(t, v, 2, want)
			})
		}
	}
}
