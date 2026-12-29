//go:build e2e

// Package e2e tests the containers as a user runs them.
package e2e

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const composeFile = "../../deploy/demo/compose.yaml"

func TestDemo(t *testing.T) {
	// A project name of its own keeps the test away from a demo that someone
	// is running.
	project := fmt.Sprintf("aegisvlt-e2e-%d", os.Getpid())
	compose := func(ctx context.Context, args ...string) (stdout, stderr string, err error) {
		cmd := exec.CommandContext(ctx, "docker", append([]string{"compose", "-p", project, "-f", composeFile}, args...)...)
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err = cmd.Run()
		return out.String(), errOut.String(), err
	}
	t.Cleanup(func() {
		// t.Context() has ended here.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if _, stderr, err := compose(ctx, "down", "-v", "--rmi", "local", "--remove-orphans"); err != nil {
			t.Errorf("clean up: %v\n%s", err, stderr)
		}
	})

	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	// The second run finds the database and the key of the first.
	for _, name := range []string{"clean state", "again"} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, err := compose(ctx, "run", "--rm", "-T", "demo")
			if err != nil {
				logs, _, _ := compose(ctx, "logs", "--no-color")
				t.Fatalf("demo: %v\nstdout:\n%s\nstderr:\n%s\nlogs:\n%s", err, stdout, stderr, logs)
			}
			checkDemo(t, stdout)
		})
	}

	logs, stderr, err := compose(ctx, "logs", "--no-color")
	if err != nil {
		t.Fatalf("logs: %v\n%s", err, stderr)
	}
	if !strings.Contains(logs, "/v1/fetch") {
		t.Error("the server's log is missing, so the next check proves nothing")
	}
	if strings.Contains(logs, "not-a-real-password") {
		t.Error("a container's log holds a value")
	}
}

func checkDemo(t *testing.T, stdout string) {
	t.Helper()
	sections := make(map[string]string)
	for _, section := range strings.Split(stdout, "\n==> ")[1:] {
		heading, body, _ := strings.Cut(section, "\n")
		sections[heading] = body
	}
	for _, want := range []struct {
		heading string
		present string
		absent  string
	}{
		{"What Postgres stores", "DB_PASSWORD", "not-a-real-password"},
		{"Run a command with the secret", "-- sh -c 'env | grep ^DB_'\nDB_PASSWORD=not-a-real-password-1\n", ""},
		{"Change the secret and run again", "DB_PASSWORD=not-a-real-password-2\n", "DB_PASSWORD=not-a-real-password-1"},
		{"Roll back and run again", "DB_PASSWORD=not-a-real-password-1\n", "DB_PASSWORD=not-a-real-password-2"},
		{"History", "rollback to 1", "not-a-real-password"},
	} {
		body, ok := sections[want.heading]
		if !ok {
			t.Errorf("no section %q in:\n%s", want.heading, stdout)
			continue
		}
		if !strings.Contains(body, want.present) {
			t.Errorf("section %q does not contain %q:\n%s", want.heading, want.present, body)
		}
		if want.absent != "" && strings.Contains(body, want.absent) {
			t.Errorf("section %q contains %q:\n%s", want.heading, want.absent, body)
		}
	}
}
