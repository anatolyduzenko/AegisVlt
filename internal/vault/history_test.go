package vault

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

func mustRollback(t *testing.T, v *Vault, to int64) int64 {
	t.Helper()
	version, err := v.Rollback(t.Context(), "shop", "prod", "bob", to)
	if err != nil {
		t.Fatalf("Rollback(%d): %v", to, err)
	}
	return version
}

// newRolledBackVault holds v1 A=1; v2 A=2,B=2; v3 a rollback to 1.
func newRolledBackVault(t *testing.T) *Vault {
	t.Helper()
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"A": "2", "B": "2"}})
	if got := mustRollback(t, v, 1); got != 3 {
		t.Fatalf("rollback created version %d, want 3", got)
	}
	return v
}

func TestRollbackRestoresValues(t *testing.T) {
	requireBundle(t, newRolledBackVault(t), 3, map[string]string{"A": "1"})
}

func TestRollbackRestoresDeletedName(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	mustApply(t, v, Change{Delete: []string{"A"}})
	mustRollback(t, v, 1)
	requireBundle(t, v, 3, map[string]string{"A": "1"})
}

func TestRollbackOfRollback(t *testing.T) {
	v := newRolledBackVault(t)
	mustRollback(t, v, 2)
	requireBundle(t, v, 4, map[string]string{"A": "2", "B": "2"})
}

func TestRollbackRejects(t *testing.T) {
	v := newRolledBackVault(t)
	for _, to := range []int64{99, 0, -1, 3} {
		_, err := v.Rollback(t.Context(), "shop", "prod", "bob", to)
		requireInvalid(t, err)
	}
	requireBundle(t, v, 3, map[string]string{"A": "1"})
}

func TestRollbackLeavesUnchangedNamesAlone(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"SAME": "1", "A": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"A": "2"}})
	mustRollback(t, v, 1)
	got, err := v.ListSecrets(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("ListSecrets: %v", err)
	}
	if want := []SecretInfo{{"A", 3}, {"SAME", 1}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("ListSecrets = %v, want %v", got, want)
	}
}

func TestRollbackWithoutDifference(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"B": "1"}})
	mustApply(t, v, Change{Delete: []string{"B"}})
	mustRollback(t, v, 1)
	requireBundle(t, v, 4, map[string]string{"A": "1"})
	history, err := v.History(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if got := history[0]; got.Version != 4 || got.Changed == nil || len(got.Changed) != 0 {
		t.Fatalf("newest = %+v, want version 4 with an empty, non-nil Changed", got)
	}
}

func TestRollbackRefusesCorruptValue(t *testing.T) {
	v, pool := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"A": "2"}})
	if _, err := pool.Exec(t.Context(),
		`update secret_entries set ciphertext = '\x00' where version = 1`); err != nil {
		t.Fatalf("corrupt: %v", err)
	}
	if _, err := v.Rollback(t.Context(), "shop", "prod", "bob", 1); !errors.Is(err, envelope.ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
	requireBundle(t, v, 2, map[string]string{"A": "2"})
}

func TestRollbackDuringApply(t *testing.T) {
	v, _ := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	mustApply(t, v, Change{Set: map[string]string{"A": "2"}})
	const each = 8
	errs := make([]error, 2*each)
	var wg sync.WaitGroup
	for i := range each {
		wg.Go(func() {
			_, errs[2*i] = v.Rollback(t.Context(), "shop", "prod", "bob", 1)
		})
		wg.Go(func() {
			_, errs[2*i+1] = v.Apply(t.Context(), "shop", "prod", "alice",
				Change{Set: map[string]string{fmt.Sprintf("S%d", i): "x"}})
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("concurrent changes: %v", err)
	}
	got, err := v.Fetch(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if got.Version != 2+2*each || got.Secrets["A"] != "1" {
		t.Fatalf("version %d with A=%q, want version %d with A=1", got.Version, got.Secrets["A"], 2+2*each)
	}
}

func TestHistoryListsNamesOnly(t *testing.T) {
	v := newRolledBackVault(t)
	got, err := v.History(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	for i := range got {
		if age := time.Since(got[i].CreatedAt); age < -time.Minute || age > 10*time.Minute {
			t.Errorf("version %d: CreatedAt is %v ago", got[i].Version, age)
		}
		got[i].CreatedAt = time.Time{}
	}
	one := int64(1)
	want := []VersionInfo{
		{Version: 3, Kind: "rollback", RolledBackTo: &one, Changed: []string{"A", "B"}, CreatedBy: "bob"},
		{Version: 2, Kind: "change", Changed: []string{"A", "B"}, CreatedBy: "alice"},
		{Version: 1, Kind: "change", Changed: []string{"A"}, CreatedBy: "alice"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("History = %+v, want %+v", got, want)
	}
}

func TestHistoryOfEmptyEnvironment(t *testing.T) {
	v, _ := newVault(t)
	got, err := v.History(t.Context(), "shop", "prod")
	if err != nil {
		t.Fatalf("History: %v", err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("History = %#v, want an empty, non-nil slice", got)
	}
}

func TestHistoryAndRollbackUnknownEnvironment(t *testing.T) {
	v, _ := newVault(t)
	if _, err := v.History(t.Context(), "shop", "dev"); !errors.Is(err, ErrNotFound) {
		t.Errorf("History: err = %v, want ErrNotFound", err)
	}
	if _, err := v.Rollback(t.Context(), "shop", "dev", "bob", 1); !errors.Is(err, ErrNotFound) {
		t.Errorf("Rollback: err = %v, want ErrNotFound", err)
	}
}

// Without an index on the version, the time grows with the square of the
// number of versions.
func TestHistoryUsesVersionIndex(t *testing.T) {
	v, pool := newVault(t)
	mustApply(t, v, Change{Set: map[string]string{"A": "1"}})
	for _, sql := range []string{
		`insert into environment_versions (environment_id, version, kind, created_by)
		 select id, n, 'change', 'x' from environments, generate_series(2, 2000) n`,
		`insert into secret_entries (environment_id, name, version)
		 select id, 'N' || n % 20, n from environments, generate_series(2, 2000) n`,
		`analyze`,
	} {
		if _, err := pool.Exec(t.Context(), sql); err != nil {
			t.Fatalf("Exec: %v", err)
		}
	}
	var envID string
	if err := pool.QueryRow(t.Context(), `select id::text from environments`).Scan(&envID); err != nil {
		t.Fatalf("query: %v", err)
	}
	rows, err := pool.Query(t.Context(), `explain `+selectHistory, envID)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	if text := strings.Join(plan, "\n"); !strings.Contains(text, "secret_entries_version") {
		t.Errorf("the plan does not use the index:\n%s", text)
	}
}
