package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/anatolyduzenko/AegisVlt/internal/api/apitest"
	"github.com/anatolyduzenko/AegisVlt/internal/client"
)

type cli struct {
	t   *testing.T
	env map[string]string
}

func (c cli) run(stdin string, args ...string) (code int, stdout, stderr string) {
	c.t.Helper()
	var out, errOut bytes.Buffer
	getenv := func(name string) string { return c.env[name] }
	code = run(c.t.Context(), args, getenv, strings.NewReader(stdin), &out, &errOut)
	return code, out.String(), errOut.String()
}

// ok runs a command that must succeed. The arguments are split at spaces.
func (c cli) ok(stdin, args string) (stdout string) {
	c.t.Helper()
	code, stdout, stderr := c.run(stdin, strings.Fields(args)...)
	if code != 0 || stderr != "" {
		c.t.Fatalf("%s: exit code %d, stderr %q", args, code, stderr)
	}
	return stdout
}

func requireOutput(t *testing.T, got, pattern string) {
	t.Helper()
	if !regexp.MustCompile(pattern).MatchString(got) {
		t.Errorf("output %q does not match %q", got, pattern)
	}
}

func TestAdminCommandsEndToEnd(t *testing.T) {
	server := apitest.New(t)
	c := cli{t, map[string]string{"AEGISVLT_SERVER": server.URL, "AEGISVLT_ADMIN_TOKEN": server.AdminToken}}
	fetch := func() map[string]string {
		t.Helper()
		api, err := client.New(server.URL, false)
		if err != nil {
			t.Fatalf("client.New: %v", err)
		}
		got, err := api.Fetch(t.Context(), server.WorkloadToken, "shop", "prod")
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		return got.Secrets
	}

	c.ok("", "project create shop")
	c.ok("", "env create -p shop prod")
	c.ok("", "env create --project shop dev")
	requireOutput(t, c.ok("", "project list"), `(?m)^shop +dev, prod$`)

	requireOutput(t, c.ok("first\n", "secret set -p shop -e prod DB_URL"), `version 1\n$`)
	c.ok("second\n", "secret set --project shop --env prod DB_URL")
	if got := fetch()["DB_URL"]; got != "second" {
		t.Errorf("DB_URL = %q, want second", got)
	}
	pem := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(pem, []byte("line\nline\n"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	c.ok("", "secret set -p shop -e prod PEM --from-file "+pem)
	if got := fetch()["PEM"]; got != "line\nline\n" {
		t.Errorf("PEM = %q, want the exact file", got)
	}
	list := c.ok("", "secret list -p shop -e prod")
	requireOutput(t, list, `(?m)^DB_URL +2$`)
	requireOutput(t, list, `(?m)^PEM +3$`)

	c.ok("", "secret delete -p shop -e prod DB_URL PEM")
	if got := fetch(); len(got) != 0 {
		t.Errorf("%d secrets left after delete", len(got))
	}
	requireOutput(t, c.ok("", "secret rollback -p shop -e prod --to 1"), `version 5\n$`)
	if got := fetch(); len(got) != 1 || got["DB_URL"] != "first" {
		t.Errorf("after the rollback: %d secrets, DB_URL = %q", len(got), got["DB_URL"])
	}

	history := c.ok("", "secret history -p shop -e prod")
	requireOutput(t, history, `(?m)^5 +rollback to 1 +alice +\S+ +DB_URL$`)
	requireOutput(t, history, `(?m)^4 +change +alice +\S+ +DB_URL, PEM$`)
	requireOutput(t, c.ok("", "key rewrap"), `0 .*`+server.ActiveKeyID)
	for _, value := range []string{"first", "second"} {
		if strings.Contains(list+history, value) {
			t.Errorf("a listing shows the value %q", value)
		}
	}
}

func TestServerErrorsAreShown(t *testing.T) {
	server := apitest.New(t)
	c := cli{t, map[string]string{"AEGISVLT_SERVER": server.URL, "AEGISVLT_ADMIN_TOKEN": server.AdminToken}}
	for args, want := range map[string]string{
		"project create Not_Valid":     "name must match",
		"secret list -p shop -e nope":  "no such project or environment",
		"env create -p nope prod":      "no such project",
		"secret delete -p a -e b NAME": "no such project",
	} {
		code, stdout, stderr := c.run("", strings.Fields(args)...)
		if code != 1 || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("%s: exit code %d, stdout %q, stderr %q, want %q", args, code, stdout, stderr, want)
		}
	}
	c.env["AEGISVLT_ADMIN_TOKEN"] = "aegisvlt_adm_wrong"
	code, _, stderr := c.run("", "project", "list")
	if code != 1 || !strings.Contains(stderr, "invalid token") || strings.Contains(stderr, "aegisvlt_adm_wrong") {
		t.Errorf("wrong token: exit code %d, stderr %q", code, stderr)
	}
}

func TestSecretSetRefusesValueArgument(t *testing.T) {
	// No server: the command must fail before it needs one.
	c := cli{t, map[string]string{"AEGISVLT_SERVER": "http://127.0.0.1:1", "AEGISVLT_ADMIN_TOKEN": "token"}}
	for _, args := range [][]string{
		{"DB_URL=hunter2"},
		{"DB_URL", "hunter2"},
		{"DB_URL", "-xhunter2"},
		{"DB_URL", "--value=hunter2"},
		{"DB_URL", "--hunter2"},
	} {
		code, _, stderr := c.run("", append([]string{"secret", "set", "-p", "shop", "-e", "prod"}, args...)...)
		if code == 0 || !strings.Contains(stderr, "stdin") {
			t.Errorf("%q: exit code %d, stderr %q, want advice to use stdin", args, code, stderr)
		}
		if strings.Contains(stderr, "hunter2") {
			t.Errorf("%q: error repeats the value: %q", args, stderr)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	valid := map[string]string{"AEGISVLT_SERVER": "http://127.0.0.1:1", "AEGISVLT_ADMIN_TOKEN": "token"}
	for name, tt := range map[string]struct {
		env  map[string]string
		args string
		want string
	}{
		"no server":           {map[string]string{"AEGISVLT_ADMIN_TOKEN": "token"}, "project list", "AEGISVLT_SERVER"},
		"no token":            {map[string]string{"AEGISVLT_SERVER": "http://127.0.0.1:1"}, "project list", "AEGISVLT_ADMIN_TOKEN"},
		"plain HTTP":          {map[string]string{"AEGISVLT_SERVER": "http://example.com", "AEGISVLT_ADMIN_TOKEN": "t"}, "project list", "AEGISVLT_ALLOW_PLAIN_HTTP"},
		"unknown command":     {valid, "nope", "unknown command"},
		"unknown subcommand":  {valid, "secret nope", "history"},
		"no subcommand":       {valid, "secret", "history"},
		"no project":          {valid, "secret list -e prod", "project"},
		"no environment":      {valid, "secret list -p shop", "env"},
		"no name":             {valid, "secret delete -p shop -e prod", "name"},
		"rollback without to": {valid, "secret rollback -p shop -e prod", "to"},
		"server down":         {valid, "project list", "refused"},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := cli{t, tt.env}.run("", strings.Fields(tt.args)...)
			if code != 1 || stdout != "" || !strings.Contains(strings.ToLower(stderr), strings.ToLower(tt.want)) {
				t.Errorf("exit code %d, stdout %q, stderr %q, want an error with %q", code, stdout, stderr, tt.want)
			}
		})
	}
}
