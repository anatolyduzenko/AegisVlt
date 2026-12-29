//go:build linux || darwin

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/cobra"
)

// credentials are removed from the child's environment.
var credentials = []string{"AEGISVLT_OIDC_TOKEN", "AEGISVLT_OIDC_TOKEN_FILE", "AEGISVLT_ADMIN_TOKEN"}

func runCommand(getenv func(string) string) *cobra.Command {
	var s scope
	var override bool
	cmd := &cobra.Command{
		Use:   "run -p PROJECT -e ENV [--override] -- COMMAND [ARGS...]",
		Short: "Run a command with an environment's secrets as environment variables",
		Long: `Run a command with an environment's secrets as environment variables.

The OIDC token comes from AEGISVLT_OIDC_TOKEN, or from the file named by
AEGISVLT_OIDC_TOKEN_FILE. The command does not see either of them.

The exit code is that of the command, or 125 if aegisvlt fails, 126 if the
command cannot be executed, and 127 if it is not found.`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("no command given: aegisvlt run -p PROJECT -e ENV -- COMMAND [ARGS...]")
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			return fetchAndExec(cmd.Context(), getenv, s, override, args)
		},
	}
	// Everything after the command's name belongs to the command.
	cmd.Flags().SetInterspersed(false)
	s.addBoth(cmd)
	cmd.Flags().BoolVar(&override, "override", false, "replace variables that are already set")
	return cmd
}

// fetchAndExec replaces this process with the command, so signals and the
// exit code need no forwarding. It returns only on an error.
func fetchAndExec(ctx context.Context, getenv func(string) string, s scope, override bool, args []string) error {
	// First, so that a mistyped command does not fetch any secret.
	path, err := exec.LookPath(args[0])
	if err != nil {
		return commandError(err)
	}
	token, err := oidcToken(getenv)
	if err != nil {
		return err
	}
	c, err := newClient(getenv)
	if err != nil {
		return err
	}
	bundle, err := c.Fetch(ctx, token, s.project, s.env)
	if err != nil {
		return fmt.Errorf("fetch %s/%s: %w", s.project, s.env, err)
	}
	env, err := buildEnv(os.Environ(), bundle.Secrets, override)
	if err != nil {
		return err
	}
	// The command would not get a signal that arrived until now.
	if ctx.Err() != nil {
		return errors.New("interrupted")
	}
	return commandError(&exec.Error{Name: args[0], Err: syscall.Exec(path, args, env)})
}

// commandError adds the exit codes that shells use.
func commandError(err error) error {
	if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
		return &exitError{code: 127, err: err}
	}
	return &exitError{code: 126, err: err}
}

func oidcToken(getenv func(string) string) (string, error) {
	token, file := getenv("AEGISVLT_OIDC_TOKEN"), getenv("AEGISVLT_OIDC_TOKEN_FILE")
	switch {
	case token != "" && file != "":
		return "", errors.New("set only one of AEGISVLT_OIDC_TOKEN and AEGISVLT_OIDC_TOKEN_FILE")
	case file != "":
		data, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("AEGISVLT_OIDC_TOKEN_FILE: %w", err)
		}
		token = string(data)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return "", errors.New("no OIDC token: set AEGISVLT_OIDC_TOKEN or AEGISVLT_OIDC_TOKEN_FILE")
	}
	return token, nil
}

// buildEnv returns the environment for the command: the current one without
// AegisVlt's credentials, and the secrets. A secret whose name is already
// set is an error, unless override is true.
func buildEnv(current []string, secrets map[string]string, override bool) ([]string, error) {
	var env, conflicts []string
	for _, entry := range current {
		name, _, _ := strings.Cut(entry, "=")
		if slices.Contains(credentials, name) {
			continue
		}
		if _, ok := secrets[name]; ok {
			conflicts = append(conflicts, name)
			continue // so that the name ends up in the result only once
		}
		env = append(env, entry)
	}
	if len(conflicts) > 0 && !override {
		slices.Sort(conflicts)
		return nil, fmt.Errorf("already set in the environment: %s; unset them, or use --override to replace them",
			strings.Join(slices.Compact(conflicts), ", "))
	}
	added := make([]string, 0, len(secrets))
	for name, value := range secrets {
		added = append(added, name+"="+value)
	}
	slices.Sort(added)
	return append(env, added...), nil
}
