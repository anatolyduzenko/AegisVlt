// Package apitest runs the real API on a throwaway database for tests of its
// clients.
package apitest

import (
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/admin"
	"github.com/anatolyduzenko/AegisVlt/internal/api"
	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc/testissuer"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

// Server is a running API without any projects.
type Server struct {
	URL           string
	AdminToken    string
	WorkloadToken string // an OIDC token that may fetch
	ActiveKeyID   string
}

// New starts a server that stops with the test.
func New(t *testing.T) *Server {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("apitest: %v", err)
		}
	}
	const audience = "aegisvlt-test"
	pool := dbtest.New(t)

	line, err := envelope.GenerateKeyLine()
	must(err)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	must(os.WriteFile(keyFile, []byte(line+"\n"), 0o600))
	keys, err := envelope.LoadKeyFile(keyFile)
	must(err)

	issuerServer := httptest.NewUnstartedServer(nil)
	issuerURL := "http://" + issuerServer.Listener.Addr().String()
	issuer, err := testissuer.New(issuerURL)
	must(err)
	issuerServer.Config.Handler = issuer.Handler()
	issuerServer.Start()
	t.Cleanup(issuerServer.Close)
	verifier, err := oidc.NewVerifier(t.Context(), issuerURL, audience)
	must(err)

	s := &Server{ActiveKeyID: keys.ActiveID()}
	s.AdminToken, err = admin.Create(t.Context(), pool, "alice", admin.RoleAdmin, time.Hour)
	must(err)
	s.WorkloadToken, err = issuer.Mint(map[string]any{"aud": audience, "sub": "repo:shop"})
	must(err)

	v := vault.New(pool, keys)
	server := httptest.NewServer(api.New(api.Config{
		Vault: v, Fetcher: v, Pool: pool, Verifier: verifier, Log: slog.New(slog.DiscardHandler),
	}))
	t.Cleanup(server.Close)
	s.URL = server.URL
	return s
}
