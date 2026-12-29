package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"maps"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

var (
	keyA = "A:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	keyB = "B:" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
)

// newEnvironmentsUnderA creates environments in project "shop" with master
// key A. Each holds one secret, NAME, with the environment's name as value.
func newEnvironmentsUnderA(t *testing.T, envs ...string) *pgxpool.Pool {
	t.Helper()
	pool := dbtest.New(t)
	v := New(pool, loadKeys(t, keyA))
	if err := v.CreateProject(t.Context(), "shop"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	for _, env := range envs {
		if err := v.CreateEnvironment(t.Context(), "shop", env); err != nil {
			t.Fatalf("CreateEnvironment: %v", err)
		}
		if _, err := v.Apply(t.Context(), "shop", env, "alice", Change{Set: map[string]string{"NAME": env}}); err != nil {
			t.Fatalf("Apply: %v", err)
		}
	}
	return pool
}

func requireNames(t *testing.T, v *Vault, envs ...string) {
	t.Helper()
	for _, env := range envs {
		got, err := v.Fetch(t.Context(), "shop", env)
		if err != nil {
			t.Fatalf("Fetch(%s): %v", env, err)
		}
		if !maps.Equal(got.Secrets, map[string]string{"NAME": env}) {
			t.Fatalf("Fetch(%s) returned other values", env)
		}
	}
}

func TestRotation(t *testing.T) {
	pool := newEnvironmentsUnderA(t, "dev", "prod")

	both := New(pool, loadKeys(t, keyB, keyA))
	for _, want := range []int{2, 0} {
		got, err := both.Rewrap(t.Context())
		if err != nil {
			t.Fatalf("Rewrap: %v", err)
		}
		if got != want {
			t.Fatalf("Rewrap = %d, want %d", got, want)
		}
	}

	onlyB := New(pool, loadKeys(t, keyB))
	if err := onlyB.CheckKeys(t.Context()); err != nil {
		t.Fatalf("CheckKeys: %v", err)
	}
	requireNames(t, onlyB, "dev", "prod")
	// The old key no longer opens anything.
	var unknown envelope.UnknownKeyError
	if _, err := New(pool, loadKeys(t, keyA)).Fetch(t.Context(), "shop", "prod"); !errors.As(err, &unknown) {
		t.Fatalf("Fetch with the old key: err = %v, want UnknownKeyError", err)
	}
}

func TestCheckKeysNamesMissingKey(t *testing.T) {
	pool := newEnvironmentsUnderA(t, "dev", "prod")
	err := New(pool, loadKeys(t, keyB)).CheckKeys(t.Context())
	var missing MissingKeysError
	if !errors.As(err, &missing) {
		t.Fatalf("err = %v, want MissingKeysError", err)
	}
	if !reflect.DeepEqual(missing.KeyIDs, []string{"A"}) {
		t.Fatalf("KeyIDs = %v, want [A]", missing.KeyIDs)
	}
	if !strings.Contains(err.Error(), `"A"`) {
		t.Fatalf("message %q does not name the key", err)
	}
}

func TestCheckKeysAcceptsLoadedKeys(t *testing.T) {
	pool := newEnvironmentsUnderA(t)
	if err := New(pool, loadKeys(t, keyB)).CheckKeys(t.Context()); err != nil {
		t.Errorf("no environments: %v", err)
	}
	pool = newEnvironmentsUnderA(t, "prod")
	if err := New(pool, loadKeys(t, keyB, keyA)).CheckKeys(t.Context()); err != nil {
		t.Errorf("inactive key in use: %v", err)
	}
}

func TestRewrapWithMissingKey(t *testing.T) {
	pool := newEnvironmentsUnderA(t, "prod")
	count, err := New(pool, loadKeys(t, keyB)).Rewrap(t.Context())
	var unknown envelope.UnknownKeyError
	if !errors.As(err, &unknown) || unknown.KeyID != "A" || count != 0 {
		t.Fatalf("Rewrap = %d, %v, want 0 and UnknownKeyError for A", count, err)
	}
	requireNames(t, New(pool, loadKeys(t, keyA)), "prod")
}

func TestConcurrentRewrapCountsOnce(t *testing.T) {
	envs := []string{"e1", "e2", "e3", "e4", "e5", "e6"}
	pool := newEnvironmentsUnderA(t, envs...)
	v := New(pool, loadKeys(t, keyB, keyA))
	counts, errs := make([]int, 4), make([]error, 4)
	var wg sync.WaitGroup
	for i := range counts {
		wg.Go(func() { counts[i], errs[i] = v.Rewrap(t.Context()) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	total := 0
	for _, count := range counts {
		total += count
	}
	if total != len(envs) {
		t.Fatalf("rewrapped %d in total, want %d", total, len(envs))
	}
	requireNames(t, New(pool, loadKeys(t, keyB)), envs...)
}

func TestFetchDuringRewrap(t *testing.T) {
	envs := []string{"e1", "e2", "e3", "e4"}
	pool := newEnvironmentsUnderA(t, envs...)
	toA, toB := New(pool, loadKeys(t, keyA, keyB)), New(pool, loadKeys(t, keyB, keyA))

	done := make(chan struct{})
	fetches, errs := make([]int, 4), make([]error, 4)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				if _, errs[i] = toA.Fetch(t.Context(), "shop", envs[i]); errs[i] != nil {
					return
				}
				fetches[i]++
			}
		})
	}
	// Rewrap back and forth, so that many fetches overlap with one.
	var rewrapErr error
	for i := 0; i < 20 && rewrapErr == nil; i++ {
		if _, rewrapErr = toB.Rewrap(t.Context()); rewrapErr == nil {
			_, rewrapErr = toA.Rewrap(t.Context())
		}
	}
	close(done)
	wg.Wait()
	if err := errors.Join(append(errs, rewrapErr)...); err != nil {
		t.Fatalf("fetch or rewrap: %v", err)
	}
	for i, n := range fetches {
		if n == 0 {
			t.Errorf("goroutine %d never fetched during a rewrap", i)
		}
	}
}
