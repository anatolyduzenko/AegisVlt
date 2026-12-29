package admin

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
)

func mustCreate(t *testing.T, pool *pgxpool.Pool, name string, role Role) string {
	t.Helper()
	token, err := Create(t.Context(), pool, name, role, time.Hour)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return token
}

func expire(t *testing.T, pool *pgxpool.Pool, name string) {
	t.Helper()
	tag, err := pool.Exec(t.Context(),
		`update admin_tokens set expires_at = now() - interval '1 second' where name = $1`, name)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("expire: %d rows, %v", tag.RowsAffected(), err)
	}
}

func TestAdminTokenLifecycle(t *testing.T) {
	pool := dbtest.New(t)
	for name, role := range map[string]Role{"ci-admin": RoleAdmin, "reader": RoleAuditor} {
		token := mustCreate(t, pool, name, role)
		if !regexp.MustCompile(`^aegisvlt_adm_[A-Za-z0-9_-]{43}$`).MatchString(token) {
			t.Fatal("token does not have the documented format")
		}
		got, err := Authenticate(t.Context(), pool, token)
		if err != nil {
			t.Fatalf("Authenticate: %v", err)
		}
		if want := (Identity{Name: name, Role: role}); got != want {
			t.Fatalf("Identity = %+v, want %+v", got, want)
		}
	}
}

func TestAdminTokenLifetime(t *testing.T) {
	pool := dbtest.New(t)
	mustCreate(t, pool, "ci-admin", RoleAdmin)
	var left time.Duration
	if err := pool.QueryRow(t.Context(), `select expires_at - now() from admin_tokens`).Scan(&left); err != nil {
		t.Fatalf("query: %v", err)
	}
	if left > time.Hour || left < 50*time.Minute {
		t.Fatalf("token expires in %v, want about 1h", left)
	}
}

func TestAdminTokenRejected(t *testing.T) {
	pool := dbtest.New(t)
	valid := mustCreate(t, pool, "valid", RoleAdmin)
	expired := mustCreate(t, pool, "expired", RoleAdmin)
	expire(t, pool, "expired")

	for name, token := range map[string]string{
		"expired":      expired,
		"unknown":      "aegisvlt_adm_" + strings.Repeat("A", 43),
		"empty":        "",
		"prefix only":  "aegisvlt_adm_",
		"wrong prefix": "aegisvlt_xyz_" + strings.TrimPrefix(valid, "aegisvlt_adm_"),
		"no prefix":    strings.TrimPrefix(valid, "aegisvlt_adm_"),
		"trailing":     valid + "A",
		"NUL":          valid + "\x00",
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Authenticate(t.Context(), pool, token); !errors.Is(err, ErrUnauthorized) || got != (Identity{}) {
				t.Fatalf("Authenticate = %+v, %v, want ErrUnauthorized", got, err)
			}
		})
	}
}

// An outage must not look like a bad token.
func TestAuthenticateReportsDatabaseFailure(t *testing.T) {
	pool := dbtest.New(t)
	token := mustCreate(t, pool, "ci-admin", RoleAdmin)
	pool.Close()
	if _, err := Authenticate(t.Context(), pool, token); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatalf("err = %v, want an error other than ErrUnauthorized", err)
	}
}

func TestCreateRejects(t *testing.T) {
	pool := dbtest.New(t)
	mustCreate(t, pool, "taken", RoleAdmin)
	for name, in := range map[string]struct {
		name string
		role Role
		ttl  time.Duration
	}{
		"taken name":   {"taken", RoleAdmin, time.Hour},
		"empty name":   {"", RoleAdmin, time.Hour},
		"newline":      {"a\nb", RoleAdmin, time.Hour},
		"unknown role": {"new", "root", time.Hour},
		"zero ttl":     {"new", RoleAdmin, 0},
		"negative ttl": {"new", RoleAdmin, -time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			if token, err := Create(t.Context(), pool, in.name, in.role, in.ttl); err == nil || token != "" {
				t.Fatalf("Create returned a token, or no error: %v", err)
			}
		})
	}
}

// Names are unique and tokens expire, so an expired name must be reusable.
func TestExpiredNameCanBeReused(t *testing.T) {
	pool := dbtest.New(t)
	old := mustCreate(t, pool, "ci-admin", RoleAdmin)
	expire(t, pool, "ci-admin")
	renewed := mustCreate(t, pool, "ci-admin", RoleAuditor)

	got, err := Authenticate(t.Context(), pool, renewed)
	if err != nil || got != (Identity{Name: "ci-admin", Role: RoleAuditor}) {
		t.Fatalf("new token: %+v, %v", got, err)
	}
	if _, err := Authenticate(t.Context(), pool, old); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("old token: err = %v, want ErrUnauthorized", err)
	}
}

func TestAdminTokenNotStored(t *testing.T) {
	pool := dbtest.New(t)
	token := mustCreate(t, pool, "ci-admin", RoleAdmin)
	rows, err := pool.Query(t.Context(), `select t::text from admin_tokens t`)
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	lines, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatalf("query: %v", err)
	}
	dump := strings.Join(lines, "\n")
	if !strings.Contains(dump, "ci-admin") {
		t.Fatal("dump does not hold the token's name")
	}
	encoded := strings.TrimPrefix(token, "aegisvlt_adm_")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatalf("decode token: %v", err)
	}
	for form, text := range map[string]string{
		"text":         encoded,
		"text in hex":  hex.EncodeToString([]byte(encoded)),
		"bytes in hex": hex.EncodeToString(raw),
	} {
		if strings.Contains(dump, text) {
			t.Errorf("admin_tokens holds the token as %s", form)
		}
	}
}

func TestRevoke(t *testing.T) {
	pool := dbtest.New(t)
	leaked := mustCreate(t, pool, "leaked", RoleAdmin)
	kept := mustCreate(t, pool, "kept", RoleAdmin)
	if err := Revoke(t.Context(), pool, "leaked"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := Authenticate(t.Context(), pool, leaked); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("revoked token: err = %v, want ErrUnauthorized", err)
	}
	if _, err := Authenticate(t.Context(), pool, kept); err != nil {
		t.Errorf("other token: %v", err)
	}
	// The name is free again, and the revoked token stays revoked.
	mustCreate(t, pool, "leaked", RoleAdmin)
	if _, err := Authenticate(t.Context(), pool, leaked); !errors.Is(err, ErrUnauthorized) {
		t.Errorf("revoked token after reusing the name: err = %v, want ErrUnauthorized", err)
	}
}

// Someone in a hurry may pass the token instead of its name. That must fail
// loudly, without repeating it.
func TestRevokeUnknownName(t *testing.T) {
	pool := dbtest.New(t)
	token := mustCreate(t, pool, "ci-admin", RoleAdmin)
	for _, name := range []string{"nope", "", token} {
		err := Revoke(t.Context(), pool, name)
		if err == nil {
			t.Fatal("Revoke of an unknown name succeeded")
		}
		if strings.Contains(err.Error(), token) {
			t.Error("error repeats the token")
		}
	}
	if _, err := Authenticate(t.Context(), pool, token); err != nil {
		t.Errorf("token was affected: %v", err)
	}
}
