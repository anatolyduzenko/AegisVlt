package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/anatolyduzenko/AegisVlt/internal/admin"
	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc/testissuer"
	"github.com/anatolyduzenko/AegisVlt/internal/vault"
)

const (
	audience = "aegisvlt-test"
	canary   = "PLAINTEXT-CANARY-7f3a"
	secrets  = "/v1/admin/projects/shop/environments/prod/secrets"
)

type fixture struct {
	t       *testing.T
	handler http.Handler
	pool    *pgxpool.Pool
	keyID   string
	log     *bytes.Buffer // requests in tests are sequential
	issuer  *testissuer.Issuer

	stopIssuer func()

	admin, auditor, workload string // tokens
}

// newFixture returns an API on a fresh database, where shop/prod holds
// API_KEY with the canary value at version 1.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, pool: dbtest.New(t), log: new(bytes.Buffer)}

	line, err := envelope.GenerateKeyLine()
	f.must(err)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	f.must(os.WriteFile(keyFile, []byte(line+"\n"), 0o600))
	keys, err := envelope.LoadKeyFile(keyFile)
	f.must(err)
	f.keyID = keys.ActiveID()

	server := httptest.NewUnstartedServer(nil)
	url := "http://" + server.Listener.Addr().String()
	f.issuer, err = testissuer.New(url)
	f.must(err)
	server.Config.Handler = f.issuer.Handler()
	server.Start()
	t.Cleanup(server.Close)
	f.stopIssuer = server.Close
	verifier, err := oidc.NewVerifier(t.Context(), url, audience)
	f.must(err)

	f.admin, err = admin.Create(t.Context(), f.pool, "alice", admin.RoleAdmin, time.Hour)
	f.must(err)
	f.auditor, err = admin.Create(t.Context(), f.pool, "audrey", admin.RoleAuditor, time.Hour)
	f.must(err)
	f.workload, err = f.issuer.Mint(map[string]any{"aud": audience, "sub": "repo:shop"})
	f.must(err)

	v := vault.New(f.pool, keys)
	f.must(v.CreateProject(t.Context(), "shop"))
	f.must(v.CreateEnvironment(t.Context(), "shop", "prod"))
	_, err = v.Apply(t.Context(), "shop", "prod", "setup", vault.Change{Set: map[string]string{"API_KEY": canary}})
	f.must(err)

	f.handler = New(Config{
		Vault: v, Fetcher: v, Pool: f.pool, Verifier: verifier,
		Log: slog.New(slog.NewJSONHandler(f.log, nil)),
	})
	return f
}

func (f *fixture) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatalf("setup: %v", err)
	}
}

func (f *fixture) do(method, path, token, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	r := httptest.NewRequestWithContext(f.t.Context(), method, path, strings.NewReader(body))
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		f.t.Errorf("%s %s: Cache-Control = %q, want no-store", method, path, got)
	}
	return w
}

func (f *fixture) fetch(project, env string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.do("POST", "/v1/fetch", f.workload, `{"project":"`+project+`","environment":"`+env+`"}`)
}

func requireError(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var got struct {
		Error struct{ Code, Message string }
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("status %d, body is not a JSON error: %v", w.Code, err)
	}
	if w.Code != status || got.Error.Code != code || got.Error.Message == "" {
		t.Fatalf("got %d %+v, want %d with code %s and a message", w.Code, got.Error, status, code)
	}
}

// requireJSON compares a response with the wanted JSON, whatever its layout.
func requireJSON(t *testing.T, w *httptest.ResponseRecorder, status int, want string) {
	t.Helper()
	var gotValue, wantValue any
	if err := json.Unmarshal([]byte(want), &wantValue); err != nil {
		t.Fatalf("test holds bad JSON: %v", err)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &gotValue); err != nil {
		t.Fatalf("status %d, body is not JSON: %v", w.Code, err)
	}
	if w.Code != status || !reflect.DeepEqual(gotValue, wantValue) {
		t.Fatalf("got %d %s, want %d %s", w.Code, w.Body, status, want)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
}

type route struct {
	method, path, body string
	adminOnly          bool
	status             int // for an authorized caller, when called in order
}

var adminRoutes = []route{
	{"GET", "/v1/admin/projects", "", false, 200},
	{"POST", "/v1/admin/projects", `{"name":"blog"}`, true, 201},
	{"POST", "/v1/admin/projects/shop/environments", `{"name":"dev"}`, true, 201},
	{"GET", secrets, "", false, 200},
	{"PATCH", secrets, `{"set":{"API_KEY":"other","B":"` + canary + `"},"delete":[]}`, true, 200},
	{"GET", "/v1/admin/projects/shop/environments/prod/versions", "", false, 200},
	{"POST", "/v1/admin/projects/shop/environments/prod/rollback", `{"to":1}`, true, 200},
	{"POST", "/v1/admin/keys/rewrap", "", true, 200},
}

func TestFetchHappyPath(t *testing.T) {
	f := newFixture(t)
	requireJSON(t, f.fetch("shop", "prod"), 200, `{"version":1,"secrets":{"API_KEY":"`+canary+`"}}`)

	requireStatus(t, f.do("POST", "/v1/admin/projects/shop/environments", f.admin, `{"name":"empty"}`), 201)
	requireJSON(t, f.fetch("shop", "empty"), 200, `{"version":0,"secrets":{}}`)
}

func requireStatus(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d, want %d; body %s", w.Code, status, w.Body)
	}
}

func TestAdminResponses(t *testing.T) {
	f := newFixture(t)
	const base = "/v1/admin/projects/shop/environments/prod"
	requireJSON(t, f.do("GET", "/v1/admin/projects", f.admin, ""), 200,
		`{"projects":[{"name":"shop","environments":["prod"]}]}`)
	requireJSON(t, f.do("PATCH", secrets, f.admin, `{"set":{"B":"2"},"delete":["API_KEY"]}`), 200, `{"version":2}`)
	requireJSON(t, f.do("GET", secrets, f.admin, ""), 200, `{"secrets":[{"name":"B","version":2}]}`)
	requireJSON(t, f.do("POST", base+"/rollback", f.admin, `{"to":1}`), 200, `{"version":3}`)
	requireJSON(t, f.do("POST", "/v1/admin/keys/rewrap", f.admin, ""), 200,
		`{"rewrapped":0,"active_key":"`+f.keyID+`"}`)

	w := f.do("GET", base+"/versions", f.admin, "")
	requireStatus(t, w, 200)
	var got struct{ Versions []map[string]any }
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	for _, version := range got.Versions {
		if _, err := time.Parse(time.RFC3339, version["created_at"].(string)); err != nil {
			t.Errorf("created_at: %v", err)
		}
		delete(version, "created_at")
	}
	want := []map[string]any{
		{"version": 3.0, "kind": "rollback", "rolled_back_to": 1.0, "changed": []any{"API_KEY", "B"}, "created_by": "alice"},
		{"version": 2.0, "kind": "change", "changed": []any{"API_KEY", "B"}, "created_by": "alice"},
		{"version": 1.0, "kind": "change", "changed": []any{"API_KEY"}, "created_by": "setup"},
	}
	if !reflect.DeepEqual(got.Versions, want) {
		t.Fatalf("versions = %v, want %v", got.Versions, want)
	}
}

func TestFetchHidesWhatExists(t *testing.T) {
	f := newFixture(t)
	want := f.fetch("nope", "prod")
	requireError(t, want, 403, "denied")
	for _, target := range [][2]string{{"shop", "nope"}, {"NOT-VALID", "prod"}, {"", ""}} {
		got := f.fetch(target[0], target[1])
		if got.Code != want.Code || got.Body.String() != want.Body.String() || !reflect.DeepEqual(got.Header(), want.Header()) {
			t.Errorf("fetch %q: %d %s, differs from an unknown project", target, got.Code, got.Body)
		}
	}
}

func TestFetchNeedsValidToken(t *testing.T) {
	f := newFixture(t)
	otherAudience, err := f.issuer.Mint(map[string]any{"aud": "someone-else"})
	f.must(err)
	for _, token := range []string{"", "garbage", otherAudience} {
		w := f.do("POST", "/v1/fetch", token, `{"project":"shop","environment":"prod"}`)
		requireError(t, w, 401, "unauthorized")
		if w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Error("401 without WWW-Authenticate: Bearer")
		}
	}
}

func TestAdminTokenCannotFetch(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{f.admin, f.auditor} {
		requireError(t, f.do("POST", "/v1/fetch", token, `{"project":"shop","environment":"prod"}`), 401, "unauthorized")
	}
}

func TestOIDCTokenCannotAdminister(t *testing.T) {
	f := newFixture(t)
	for _, r := range adminRoutes {
		for _, token := range []string{f.workload, "", "garbage"} {
			requireError(t, f.do(r.method, r.path, token, r.body), 401, "unauthorized")
		}
	}
}

func TestAuditorIsReadOnly(t *testing.T) {
	f := newFixture(t)
	for _, r := range adminRoutes {
		w := f.do(r.method, r.path, f.auditor, r.body)
		if r.adminOnly {
			requireError(t, w, 403, "denied")
		} else {
			requireStatus(t, w, 200)
		}
	}
	// Nothing changed.
	requireJSON(t, f.fetch("shop", "prod"), 200, `{"version":1,"secrets":{"API_KEY":"`+canary+`"}}`)
}

func TestNoAdminRouteReturnsValues(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{f.admin, f.auditor} {
		for _, r := range adminRoutes {
			w := f.do(r.method, r.path, token, r.body)
			if token == f.admin {
				requireStatus(t, w, r.status)
			}
			if strings.Contains(w.Body.String(), canary) {
				t.Errorf("%s %s returns a value", r.method, r.path)
			}
		}
	}
	for _, body := range leakyBodies {
		w := f.do("PATCH", secrets, f.admin, body)
		requireError(t, w, 400, "invalid")
		if strings.Contains(w.Body.String(), canary) {
			t.Errorf("error repeats a value: %s", w.Body)
		}
	}
}

// leakyBodies are invalid in ways that tempt an error message to quote the
// input.
var leakyBodies = []string{
	`{"set":{"DB_URL=` + canary + `":"x"}}`,
	`{"set":{"A":"` + canary + `\ud800"}}`,
	`{"set":{"A":"` + canary + `\u0000"}}`,
	`{"set":{"A":"x"},"` + canary + `":1}`,
	`{"set":"` + canary + `"}`,
	`{"set":{"A":"x"}} ` + canary,
	`{"set":{"` + canary + `":"x","` + canary + `":"y"}}`,
}

func TestInvalidRequests(t *testing.T) {
	f := newFixture(t)
	for name, body := range map[string]string{
		"empty body":     "",
		"not JSON":       "{",
		"unknown field":  `{"set":{"A":"1"},"extra":1}`,
		"trailing data":  `{"set":{"A":"1"}} {}`,
		"duplicate name": `{"set":{"A":"1","A":"2"}}`,
		"wrong type":     `{"set":{"A":1}}`,
		"empty change":   `{}`,
		"null value":     `{"set":{"API_KEY":null}}`,
		"null name":      `{"delete":[null]}`,
		// A decoder that replaces these would silently store another value.
		"invalid UTF-8":  "{\"set\":{\"A\":\"\xff\"}}",
		"lone surrogate": `{"set":{"A":"\ud800"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			requireError(t, f.do("PATCH", secrets, f.admin, body), 400, "invalid")
		})
	}
	requireJSON(t, f.fetch("shop", "prod"), 200, `{"version":1,"secrets":{"API_KEY":"`+canary+`"}}`)
}

func TestAdminErrors(t *testing.T) {
	f := newFixture(t)
	requireError(t, f.do("POST", "/v1/admin/projects", f.admin, `{"name":"shop"}`), 409, "exists")
	requireError(t, f.do("POST", "/v1/admin/projects", f.admin, `{"name":"Not Valid"}`), 400, "invalid")
	requireError(t, f.do("POST", "/v1/admin/projects/nope/environments", f.admin, `{"name":"dev"}`), 404, "not_found")
	requireError(t, f.do("GET", "/v1/admin/projects/shop/environments/nope/secrets", f.admin, ""), 404, "not_found")
	requireError(t, f.do("POST", "/v1/admin/projects/shop/environments/prod/rollback", f.admin, `{"to":99}`), 400, "invalid")
	requireError(t, f.do("GET", "/v1/nope", f.admin, ""), 404, "not_found")
	requireError(t, f.do("DELETE", secrets, f.admin, ""), 404, "not_found")

	w := f.do("PATCH", secrets, f.admin, `{"delete":["NEVER_SET"]}`)
	requireError(t, w, 400, "invalid")
	if !strings.Contains(w.Body.String(), "NEVER_SET") {
		t.Errorf("error does not name the unknown secret: %s", w.Body)
	}
}

func TestErrorsHideInternals(t *testing.T) {
	f := newFixture(t)
	f.pool.Close()
	for _, w := range []*httptest.ResponseRecorder{
		f.fetch("shop", "prod"),
		f.do("GET", "/v1/admin/projects", f.admin, ""),
	} {
		requireJSON(t, w, 500, `{"error":{"code":"internal","message":"internal error"}}`)
	}
	if !strings.Contains(f.log.String(), "closed pool") {
		t.Error("the log does not hold the cause")
	}
}

func TestLogsHoldNoSecrets(t *testing.T) {
	f := newFixture(t)
	f.fetch("shop", "prod")
	f.fetch("shop", "nope")
	f.do("POST", "/v1/fetch", f.admin, `{"project":"shop","environment":"prod"}`)
	f.do("POST", "/v1/fetch", f.workload+"x", `{"project":"shop","environment":"prod"}`)
	for _, token := range []string{f.admin, f.auditor, f.workload, f.admin + "x"} {
		for _, r := range adminRoutes {
			f.do(r.method, r.path, token, r.body)
		}
	}
	for _, body := range leakyBodies {
		f.do("PATCH", secrets, f.admin, body)
	}
	// Values and tokens put in the URL by mistake.
	f.do("GET", "/v1/"+canary+"?token="+f.admin, f.admin, "")
	f.do("GET", "/v1/admin/projects/"+canary+"/environments/prod/secrets", f.admin, "")
	f.pool.Close()
	f.fetch("shop", "prod")
	f.do("PATCH", secrets, f.admin, `{"set":{"A":"`+canary+`"}}`)

	log := f.log.String()
	parts := strings.Split(f.workload, ".")
	for name, text := range map[string]string{
		"value": canary, "admin token": f.admin, "auditor token": f.auditor,
		"OIDC payload": parts[1], "OIDC signature": parts[2],
	} {
		if strings.Contains(log, text) {
			t.Errorf("the log holds the %s", name)
		}
	}
}

func TestRequestLog(t *testing.T) {
	f := newFixture(t)
	f.fetch("shop", "prod")
	f.do("GET", secrets, f.auditor, "")
	f.do("GET", secrets, "", "")

	want := []map[string]any{
		{"method": "POST", "route": "/v1/fetch", "status": 200.0, "caller": "repo:shop"},
		{"method": "GET", "route": "/v1/admin/projects/{project}/environments/{environment}/secrets", "status": 200.0, "caller": "audrey"},
		{"method": "GET", "route": "/v1/admin/projects/{project}/environments/{environment}/secrets", "status": 401.0},
	}
	lines := strings.Split(strings.TrimSpace(f.log.String()), "\n")
	if len(lines) != len(want) {
		t.Fatalf("%d log lines, want one per request (%d)", len(lines), len(want))
	}
	for i, line := range lines {
		var got map[string]any
		if err := json.Unmarshal([]byte(line), &got); err != nil {
			t.Fatalf("log line: %v", err)
		}
		if _, ok := got["duration"]; !ok {
			t.Errorf("line %d has no duration", i)
		}
		maps.DeleteFunc(got, func(key string, _ any) bool {
			return key != "method" && key != "route" && key != "status" && key != "caller"
		})
		if !maps.Equal(got, want[i]) {
			t.Errorf("line %d = %v, want %v", i, got, want[i])
		}
	}
}

func TestBodyLimit(t *testing.T) {
	const limit, smallLimit = 8 << 20, 64 << 10
	f := newFixture(t)
	body := `{"set":{"A":"1"}}`
	body += strings.Repeat(" ", limit-len(body))
	requireStatus(t, f.do("PATCH", secrets, f.admin, body), 200)
	requireError(t, f.do("PATCH", secrets, f.admin, body+" "), 413, "too_large")
	fetch := `{"project":"shop","environment":"prod"}` + strings.Repeat(" ", smallLimit)
	requireError(t, f.do("POST", "/v1/fetch", f.workload, fetch), 413, "too_large")
}

func TestHealth(t *testing.T) {
	f := newFixture(t)
	requireStatus(t, f.do("GET", "/healthz", "", ""), 200)
	requireStatus(t, f.do("GET", "/readyz", "", ""), 200)
	f.pool.Close()
	requireStatus(t, f.do("GET", "/healthz", "", ""), 200)
	requireStatus(t, f.do("GET", "/readyz", "", ""), 503)
}

// JSON escapes make a body longer than its values. The limit for bodies must
// not refuse what the limits for values allow.
func TestBodyLimitAllowsFullEnvironment(t *testing.T) {
	f := newFixture(t)
	full := make(map[string]string)
	for i := range 15 {
		full[fmt.Sprintf("S%d", i)] = strings.Repeat("\x01", 64<<10) // six bytes each in JSON
	}
	body, err := json.Marshal(map[string]any{"set": full})
	f.must(err)
	requireStatus(t, f.do("PATCH", secrets, f.admin, string(body)), 200)
}

// An outage of the issuer must not look like a bad token.
func TestFetchWhenIssuerIsDown(t *testing.T) {
	f := newFixture(t)
	f.stopIssuer()
	requireError(t, f.fetch("shop", "prod"), 503, "unavailable")
	if log := f.log.String(); !strings.Contains(log, `"level":"ERROR"`) || !strings.Contains(log, "fetching keys") {
		t.Errorf("the log does not hold the cause as an error: %s", log)
	}
}
