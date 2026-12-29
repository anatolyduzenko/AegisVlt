// Command aegisvlt manages secrets on an AegisVlt server, and runs commands
// with them.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/anatolyduzenko/AegisVlt/internal/client"
)

const configHelp = `Environment:
  AEGISVLT_SERVER            server URL, such as https://aegisvlt.internal:8443
  AEGISVLT_ADMIN_TOKEN       token for the admin commands
  AEGISVLT_OIDC_TOKEN        token for "run"
  AEGISVLT_OIDC_TOKEN_FILE   file with the token for "run", instead of the token
  AEGISVLT_ALLOW_PLAIN_HTTP  "true" to allow a server without TLS on another host`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	// After the first signal, a second one ends the process at once.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr))
}

// run executes one command and returns the exit code.
func run(ctx context.Context, args []string, getenv func(string) string, stdin io.Reader, stdout, stderr io.Writer) int {
	root := &cobra.Command{
		Use:           "aegisvlt",
		Short:         "Manage and use secrets on an AegisVlt server",
		Long:          "Manage and use secrets on an AegisVlt server.\n\n" + configHelp,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(runCommand(getenv), projectCommand(getenv), envCommand(getenv), secretCommand(getenv), keyCommand(getenv))
	root.SetArgs(args)
	root.SetIn(stdin)
	root.SetOut(stdout)
	root.SetErr(stderr)
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, "aegisvlt:", err)
	var exit *exitError
	switch {
	case errors.As(err, &exit):
		return exit.code
	case cmd.Name() == "run":
		return 125 // so that it is not taken for the exit code of the command
	default:
		return 1
	}
}

// exitError is an error with its own exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

// group returns a command that only holds others.
func group(use, short string, commands ...*cobra.Command) *cobra.Command {
	names := make([]string, len(commands))
	for i, c := range commands {
		names[i] = c.Name()
	}
	g := &cobra.Command{
		Use:   use,
		Short: short,
		// Without this, a misspelled subcommand prints help and succeeds.
		Args: func(*cobra.Command, []string) error {
			return fmt.Errorf("%s needs one of: %s", use, strings.Join(names, ", "))
		},
		RunE: func(*cobra.Command, []string) error { return nil },
	}
	g.AddCommand(commands...)
	return g
}

func newClient(getenv func(string) string) (*client.Client, error) {
	server := getenv("AEGISVLT_SERVER")
	if server == "" {
		return nil, errors.New("AEGISVLT_SERVER is not set")
	}
	c, err := client.New(server, getenv("AEGISVLT_ALLOW_PLAIN_HTTP") == "true")
	if err != nil {
		return nil, fmt.Errorf("AEGISVLT_SERVER: %w", err)
	}
	return c, nil
}
