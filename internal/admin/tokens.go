// Package admin creates and checks the tokens that administrators use.
package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Role says what a token may do.
type Role string

const (
	RoleAdmin   Role = "admin"
	RoleAuditor Role = "auditor" // read-only
)

// Identity is the holder of a valid token.
type Identity struct {
	Name string
	Role Role
}

// ErrUnauthorized is returned for every token that is not valid, without
// saying why.
var ErrUnauthorized = errors.New("unauthorized")

const (
	tokenPrefix = "aegisvlt_adm_"
	tokenBytes  = 32
)

var tokenName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// Create stores a new token and returns its text, which cannot be read back
// later. The name must be free, or belong to an expired token, which is
// then replaced.
func Create(ctx context.Context, pool *pgxpool.Pool, name string, role Role, ttl time.Duration) (string, error) {
	switch {
	case !tokenName.MatchString(name):
		return "", fmt.Errorf("create admin token: name must match %s", tokenName)
	case role != RoleAdmin && role != RoleAuditor:
		return "", fmt.Errorf("create admin token: role must be %q or %q", RoleAdmin, RoleAuditor)
	case ttl <= 0:
		return "", errors.New("create admin token: lifetime must be positive")
	}
	random := make([]byte, tokenBytes)
	if _, err := rand.Read(random); err != nil {
		return "", fmt.Errorf("create admin token: %w", err)
	}
	token := tokenPrefix + base64.RawURLEncoding.EncodeToString(random)

	// Expiry is set and checked with the database's clock only, so servers
	// with different clocks agree.
	tag, err := pool.Exec(ctx, `
		insert into admin_tokens as t (name, role, token_hash, expires_at)
		values ($1, $2, $3, now() + $4::interval)
		on conflict (name) do update
		set role = excluded.role, token_hash = excluded.token_hash,
		    expires_at = excluded.expires_at, created_at = excluded.created_at
		where t.expires_at <= now()`, name, string(role), hash(token), ttl)
	if err != nil {
		return "", fmt.Errorf("create admin token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return "", fmt.Errorf("create admin token: %s already has a valid token", name)
	}
	return token, nil
}

// Authenticate returns the holder of a token, or ErrUnauthorized. Any other
// error means that the token could not be checked.
func Authenticate(ctx context.Context, pool *pgxpool.Pool, token string) (Identity, error) {
	if !strings.HasPrefix(token, tokenPrefix) {
		return Identity{}, ErrUnauthorized
	}
	var id Identity
	err := pool.QueryRow(ctx,
		`select name, role from admin_tokens where token_hash = $1 and expires_at > now()`, hash(token)).
		Scan(&id.Name, &id.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		return Identity{}, ErrUnauthorized
	}
	if err != nil {
		return Identity{}, fmt.Errorf("check admin token: %w", err)
	}
	return id, nil
}

// hash needs no salt or stretching, because a token holds 256 random bits.
func hash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// Revoke deletes a token by its name. It stops working at once on every
// server, because each request checks the database.
func Revoke(ctx context.Context, pool *pgxpool.Pool, name string) error {
	tag, err := pool.Exec(ctx, `delete from admin_tokens where name = $1`, name)
	if err != nil {
		return fmt.Errorf("revoke admin token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// The name is not repeated, because it may be a token by mistake.
		return errors.New("revoke admin token: no token has this name")
	}
	return nil
}
