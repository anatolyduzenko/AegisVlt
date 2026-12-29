//go:build linux || darwin

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/anatolyduzenko/AegisVlt/internal/api"
	"github.com/anatolyduzenko/AegisVlt/internal/api/apitest"
	"github.com/anatolyduzenko/AegisVlt/internal/client"
)

// binary is the real program. It must run as its own process, because "run"
// replaces the process.
var binary string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "aegisvlt-test")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		defer os.RemoveAll(dir)
		binary = filepath.Join(dir, "aegisvlt")
		if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build: %v\n%s", err, out)
			return 1
		}
		return m.Run()
	}())
}

type runner struct {
	t   *testing.T
	env map[string]string
}

// newRunner stores the secrets in shop/prod, and returns a runner with
// nothing but PATH and what "aegisvlt run" needs in its environment.
func newRunner(t *testing.T, secrets map[string]string) runner {
	t.Helper()
	server := apitest.New(t)
	c, err := client.New(server.URL, false)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	admin := c.Admin(server.AdminToken)
	if err := admin.CreateProject(t.Context(), "shop"); err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if err := admin.CreateEnvironment(t.Context(), "shop", "prod"); err != nil {
		t.Fatalf("CreateEnvironment: %v", err)
	}
	if _, err := admin.ChangeSecrets(t.Context(), "shop", "prod", api.ChangeRequest{Set: secrets}); err != nil {
		t.Fatalf("ChangeSecrets: %v", err)
	}
	return runner{t, map[string]string{
		"PATH": os.Getenv("PATH"), "AEGISVLT_SERVER": server.URL, "AEGISVLT_OIDC_TOKEN": server.WorkloadToken,
	}}
}

func (r runner) command(args ...string) *exec.Cmd {
	cmd := exec.CommandContext(r.t.Context(), binary, append([]string{"run", "--project", "shop", "--env", "prod"}, args...)...)
	for name, value := range r.env {
		cmd.Env = append(cmd.Env, name+"="+value)
	}
	return cmd
}

func (r runner) run(args ...string) (code int, stdout, stderr string) {
	r.t.Helper()
	cmd := r.command(args...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	var exit *exec.ExitError
	if err := cmd.Run(); err != nil && !errors.As(err, &exit) {
		r.t.Fatalf("run %q: %v", args, err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

// childEnv returns the environment of a child, by name, with every value a
// name has.
func (r runner) childEnv(flags ...string) map[string][]string {
	r.t.Helper()
	code, stdout, stderr := r.run(append(flags, "--", "env", "-0")...)
	if code != 0 || stderr != "" {
		r.t.Fatalf("exit code %d, stderr %q", code, stderr)
	}
	env := make(map[string][]string)
	for entry := range strings.SplitSeq(strings.TrimSuffix(stdout, "\x00"), "\x00") {
		name, value, _ := strings.Cut(entry, "=")
		env[name] = append(env[name], value)
	}
	return env
}

func TestRunPassesValuesExactly(t *testing.T) {
	secrets := map[string]string{
		"PEM":     "-----BEGIN KEY-----\nabc\r\n-----END KEY-----\n",
		"UNICODE": "пароль",
		"EMPTY":   "",
		"SHELL_X": `a=b c"d'$HOME` + "`id`\\",
		"LARGE":   strings.Repeat("x", 64<<10),
	}
	r := newRunner(t, secrets)
	r.env["UNRELATED"] = "kept"
	got := r.childEnv()
	for name, want := range secrets {
		if !slices.Equal(got[name], []string{want}) {
			t.Errorf("%s: the child has %d values, or not the exact one", name, len(got[name]))
		}
	}
	if !slices.Equal(got["UNRELATED"], []string{"kept"}) {
		t.Errorf("UNRELATED = %q, want kept", got["UNRELATED"])
	}
}

func TestRunRefusesToOverwrite(t *testing.T) {
	r := newRunner(t, map[string]string{"DB_URL": "from-aegisvlt", "OTHER": "x"})
	r.env["DB_URL"] = "from-environment"
	marker := filepath.Join(t.TempDir(), "started")
	code, stdout, stderr := r.run("--", "touch", marker)
	if code != 125 || stdout != "" || !strings.Contains(stderr, "DB_URL") || !strings.Contains(stderr, "--override") {
		t.Errorf("exit code %d, stdout %q, stderr %q, want 125 and advice about DB_URL", code, stdout, stderr)
	}
	if strings.Contains(stderr, "from-") || strings.Contains(stderr, "OTHER") {
		t.Errorf("stderr shows a value or an unaffected name: %q", stderr)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Error("the child was started")
	}
}

func TestRunOverride(t *testing.T) {
	r := newRunner(t, map[string]string{"DB_URL": "from-aegisvlt"})
	r.env["DB_URL"] = "from-environment"
	if got := r.childEnv("--override")["DB_URL"]; !slices.Equal(got, []string{"from-aegisvlt"}) {
		t.Errorf("DB_URL = %q, want AegisVlt's value once", got)
	}
}

func TestRunExitCodes(t *testing.T) {
	r := newRunner(t, map[string]string{"A": "1"})
	notExecutable := filepath.Join(t.TempDir(), "script")
	if err := os.WriteFile(notExecutable, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	with := func(name, value string) runner {
		env := maps.Clone(r.env)
		env[name] = value
		return runner{t, env}
	}
	for name, tt := range map[string]struct {
		r    runner
		args []string
		want int
	}{
		"success":             {r, []string{"--", "true"}, 0},
		"child fails":         {r, []string{"--", "sh", "-c", "exit 7"}, 7},
		"not found":           {r, []string{"--", "no-such-command-7f3a"}, 127},
		"path not found":      {r, []string{"--", "/no/such/command"}, 127},
		"not executable":      {r, []string{"--", notExecutable}, 126},
		"directory":           {r, []string{"--", t.TempDir()}, 126},
		"denied":              {r, []string{"--env", "nope", "--", "true"}, 125},
		"server down":         {with("AEGISVLT_SERVER", "http://127.0.0.1:1"), []string{"--", "true"}, 125},
		"invalid token":       {with("AEGISVLT_OIDC_TOKEN", "garbage"), []string{"--", "true"}, 125},
		"no token":            {with("AEGISVLT_OIDC_TOKEN", ""), []string{"--", "true"}, 125},
		"two tokens":          {with("AEGISVLT_OIDC_TOKEN_FILE", "/dev/null"), []string{"--", "true"}, 125},
		"no command":          {r, nil, 125},
		"no command after --": {r, []string{"--"}, 125},
		"unknown flag":        {r, []string{"--nope", "--", "true"}, 125},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := tt.r.run(tt.args...)
			if code != tt.want {
				t.Errorf("exit code %d, want %d; stderr %q", code, tt.want, stderr)
			}
			if ours := tt.want >= 125; ours != strings.HasPrefix(stderr, "aegisvlt: ") {
				t.Errorf("stderr %q, want a message = %v", stderr, ours)
			}
		})
	}
}

// A mistyped command must fail before any secret leaves the server.
func TestRunResolvesCommandFirst(t *testing.T) {
	r := newRunner(t, map[string]string{"A": "1"})
	r.env["AEGISVLT_SERVER"] = "http://127.0.0.1:1"
	if code, _, stderr := r.run("--", "no-such-command-7f3a"); code != 127 {
		t.Errorf("exit code %d, stderr %q, want 127 without asking the server", code, stderr)
	}
}

func TestRunLeavesChildArgumentsAlone(t *testing.T) {
	r := newRunner(t, map[string]string{"A": "1"})
	want := "--project\n--\n-e\na b\n\n"
	code, stdout, stderr := r.run("--", "printf", `%s\n`, "--project", "--", "-e", "a b", "")
	if code != 0 || stdout != want {
		t.Errorf("exit code %d, stdout %q, stderr %q, want %q", code, stdout, stderr, want)
	}
}

func TestRunForwardsSignals(t *testing.T) {
	r := newRunner(t, map[string]string{"A": "1"})
	cmd := r.command("--", "sh", "-c", `trap "exit 42" TERM; echo ready; while :; do sleep 0.05; done`)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	timer := time.AfterFunc(15*time.Second, func() { cmd.Process.Kill() })
	defer timer.Stop()
	if line, err := bufio.NewReader(stdout).ReadString('\n'); err != nil || line != "ready\n" {
		t.Fatalf("child said %q, %v", line, err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatalf("Signal: %v", err)
	}
	cmd.Wait()
	if got := cmd.ProcessState.ExitCode(); got != 42 {
		t.Errorf("exit code %d (%v), want 42", got, cmd.ProcessState)
	}
}

func TestRunHidesItsCredentials(t *testing.T) {
	r := newRunner(t, map[string]string{"A": "1"})
	r.env["AEGISVLT_ADMIN_TOKEN"] = "admin"
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte(r.env["AEGISVLT_OIDC_TOKEN"]+"\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fromFile := runner{t, maps.Clone(r.env)}
	delete(fromFile.env, "AEGISVLT_OIDC_TOKEN")
	fromFile.env["AEGISVLT_OIDC_TOKEN_FILE"] = tokenFile

	for source, r := range map[string]runner{"variable": r, "file": fromFile} {
		env := r.childEnv()
		if !slices.Equal(env["A"], []string{"1"}) {
			t.Errorf("token from %s: the child has no secret", source)
		}
		for _, name := range []string{"AEGISVLT_OIDC_TOKEN", "AEGISVLT_OIDC_TOKEN_FILE", "AEGISVLT_ADMIN_TOKEN"} {
			if _, ok := env[name]; ok {
				t.Errorf("token from %s: the child sees %s", source, name)
			}
		}
	}
}

func TestBuildEnv(t *testing.T) {
	current := []string{"A=1", "B=old", "B=older", "ODD", "AEGISVLT_ADMIN_TOKEN=t"}
	secrets := map[string]string{"C": "3", "B": "new"}
	got, err := buildEnv(current, secrets, true)
	if want := []string{"A=1", "ODD", "B=new", "C=3"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("override: got %q, %v, want %q", got, err, want)
	}
	if got, err := buildEnv(current, secrets, false); err == nil || got != nil {
		t.Errorf("no override: got %q, %v, want an error", got, err)
	}
	// Names that only start the same are different names.
	if _, err := buildEnv([]string{"BB=1"}, map[string]string{"B": "2"}, false); err != nil {
		t.Errorf("BB is not B: %v", err)
	}
}
