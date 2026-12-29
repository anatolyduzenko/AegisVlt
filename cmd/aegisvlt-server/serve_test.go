package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/db/dbtest"
	"github.com/anatolyduzenko/AegisVlt/internal/oidc/testissuer"
)

// syncBuffer may be written and read at the same time.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// command runs the program and returns its exit code and output.
func command(t *testing.T, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	var out, errOut syncBuffer
	code = run(ctx, args, getenv(env), &out, &errOut)
	return code, out.String(), errOut.String()
}

func mustCommand(t *testing.T, env map[string]string, args ...string) string {
	t.Helper()
	code, stdout, stderr := command(t, env, args...)
	if code != 0 {
		t.Fatalf("%v: exit code %d: %s", args, code, stderr)
	}
	return stdout
}

func writeKeyFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(path, []byte(mustCommand(t, nil, "keygen")), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	return path
}

func startIssuer(t *testing.T) string {
	t.Helper()
	server := httptest.NewUnstartedServer(nil)
	url := "http://" + server.Listener.Addr().String()
	issuer, err := testissuer.New(url)
	if err != nil {
		t.Fatalf("testissuer.New: %v", err)
	}
	server.Config.Handler = issuer.Handler()
	server.Start()
	t.Cleanup(server.Close)
	return url
}

// serverEnv configures a server on a fresh database and a free port. The
// issuer does not answer unless the test replaces it.
func serverEnv(t *testing.T) map[string]string {
	t.Helper()
	env := validEnv()
	delete(env, "AEGISVLT_TLS_CERT")
	delete(env, "AEGISVLT_TLS_KEY")
	env["AEGISVLT_ALLOW_PLAIN_HTTP"] = "true"
	env["AEGISVLT_LISTEN"] = "127.0.0.1:0"
	env["AEGISVLT_OIDC_ISSUER"] = "http://127.0.0.1:1"
	env["AEGISVLT_DATABASE_URL"] = dbtest.New(t).Config().ConnString()
	env["AEGISVLT_MASTER_KEY_FILE"] = writeKeyFile(t)
	return env
}

func waitFor(t *testing.T, log *syncBuffer, pattern string) []string {
	t.Helper()
	re := regexp.MustCompile(pattern)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if match := re.FindStringSubmatch(log.String()); match != nil {
			return match
		}
	}
	t.Fatalf("no %q in the log: %s", pattern, log)
	return nil
}

func getProjects(t *testing.T, address, token string) int {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), "GET", "http://"+address+"/v1/admin/projects", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	r.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("GET projects: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestServerLifecycle(t *testing.T) {
	env := serverEnv(t)
	env["AEGISVLT_OIDC_ISSUER"] = startIssuer(t)
	mustCommand(t, env, "migrate")
	stdout := mustCommand(t, env, "admin-token", "create", "--name", "alice")
	if !regexp.MustCompile(`^aegisvlt_adm_[A-Za-z0-9_-]{43}\n$`).MatchString(stdout) {
		t.Fatal("create must print the token and nothing else to stdout")
	}
	token := strings.TrimSpace(stdout)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	var log syncBuffer
	exit := make(chan int, 1)
	go func() { exit <- run(ctx, []string{"serve"}, getenv(env), io.Discard, &log) }()
	address := waitFor(t, &log, `"address":"([^"]+)"`)[1]

	if got := getProjects(t, address, token); got != 200 {
		t.Fatalf("with a token: status %d, want 200", got)
	}
	mustCommand(t, env, "admin-token", "revoke", "--name", "alice")
	if got := getProjects(t, address, token); got != 401 {
		t.Fatalf("with a revoked token: status %d, want 401", got)
	}

	stop()
	select {
	case code := <-exit:
		if code != 0 {
			t.Fatalf("exit code %d: %s", code, log.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve did not stop")
	}
	for line := range strings.Lines(log.String()) {
		if !json.Valid([]byte(line)) {
			t.Errorf("log line is not JSON: %s", line)
		}
	}
	if strings.Contains(log.String(), token) {
		t.Error("the log holds the admin token")
	}
}

func TestServeRefusesMissingMasterKey(t *testing.T) {
	env := serverEnv(t)
	oldKey, err := os.ReadFile(env["AEGISVLT_MASTER_KEY_FILE"])
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	id, _, _ := strings.Cut(string(oldKey), ":")
	createEnvironment(t, env)
	env["AEGISVLT_MASTER_KEY_FILE"] = writeKeyFile(t)

	code, _, stderr := command(t, env, "serve")
	if code == 0 || !strings.Contains(stderr, id) || !strings.Contains(stderr, "not loaded") {
		t.Fatalf("exit code %d, stderr %q, want a refusal that names key %s", code, stderr, id)
	}
}

func TestServeRefusesOldSchema(t *testing.T) {
	env := serverEnv(t)
	execSQL(t, env, "delete from goose_db_version where version_id = (select max(version_id) from goose_db_version)")
	for _, args := range [][]string{{"serve"}, {"admin-token", "create", "--name", "alice"}} {
		code, stdout, stderr := command(t, env, args...)
		if code == 0 || stdout != "" || !strings.Contains(stderr, "aegisvlt-server migrate") {
			t.Fatalf("%v: exit code %d, stderr %q, want a refusal that says to migrate", args, code, stderr)
		}
	}
}

func TestServeRefusesBadConfig(t *testing.T) {
	env := serverEnv(t)
	delete(env, "AEGISVLT_UNSAFE_TEST_ISSUER")
	code, _, stderr := command(t, env, "serve")
	if code == 0 || !strings.Contains(stderr, "AEGISVLT_UNSAFE_TEST_ISSUER") {
		t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
}

func TestCommandLineErrors(t *testing.T) {
	env := serverEnv(t)
	token := strings.TrimSpace(mustCommand(t, env, "admin-token", "create", "--name", "alice"))
	for name, args := range map[string][]string{
		"unknown command":       {"nope"},
		"unknown subcommand":    {"admin-token", "revok", "--name", "alice"},
		"create without a name": {"admin-token", "create"},
		"unknown role":          {"admin-token", "create", "--name", "bob", "--role", "root"},
		"name in use":           {"admin-token", "create", "--name", "alice"},
		"revoke without a name": {"admin-token", "revoke"},
		"revoke unknown name":   {"admin-token", "revoke", "--name", "bob"},
		"revoke by token":       {"admin-token", "revoke", token},
		"revoke token as name":  {"admin-token", "revoke", "--name", token},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := command(t, env, args...)
			if code == 0 || stdout != "" || stderr == "" {
				t.Fatalf("exit code %d, stdout %q, stderr %q, want only an error", code, stdout, stderr)
			}
			if strings.Contains(stderr, token) {
				t.Error("error repeats the token")
			}
		})
	}
}

func startHTTP(t *testing.T, handler http.Handler, certFile, keyFile string) (address string, stop func(), done chan error) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	done = make(chan error, 1)
	log := slog.New(slog.DiscardHandler)
	go func() { done <- serveHTTP(ctx, listener, handler, certFile, keyFile, log) }()
	return listener.Addr().String(), cancel, done
}

func TestServeShutsDownCleanly(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	address, stop, done := startHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		if r.Context().Err() != nil {
			w.WriteHeader(http.StatusInternalServerError)
		}
		io.WriteString(w, "complete")
	}), "", "")

	type result struct {
		status int
		body   string
		err    error
	}
	response := make(chan result, 1)
	go func() {
		resp, err := http.Get("http://" + address)
		if err != nil {
			response <- result{err: err}
			return
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		response <- result{resp.StatusCode, string(body), err}
	}()

	<-started
	stop()
	select {
	case err := <-done:
		t.Fatalf("stopped before the request was complete: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if conn, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		conn.Close()
		t.Error("still accepts connections while stopping")
	}
	close(release)
	if got := <-response; got != (result{200, "complete", nil}) {
		t.Errorf("slow request got %+v", got)
	}
	if err := <-done; err != nil {
		t.Errorf("serveHTTP: %v", err)
	}
}

func TestServeTLSVersions(t *testing.T) {
	certFile, keyFile, pool := writeCertificate(t)
	address, _, _ := startHTTP(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "ok")
	}), certFile, keyFile)
	for version, accepted := range map[uint16]bool{
		tls.VersionTLS11: false, tls.VersionTLS12: true, tls.VersionTLS13: true,
	} {
		conn, err := tls.Dial("tcp", address, &tls.Config{RootCAs: pool, MinVersion: version, MaxVersion: version})
		if (err == nil) != accepted {
			t.Errorf("%s: err = %v, want accepted = %v", tls.VersionName(version), err, accepted)
		}
		if err == nil {
			conn.Close()
		}
	}
}

func writeCertificate(t *testing.T) (certFile, keyFile string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, data := range map[string][]byte{
		certFile: certPEM, keyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, pool
}
