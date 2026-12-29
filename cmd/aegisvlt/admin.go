package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/anatolyduzenko/AegisVlt/internal/api"
	"github.com/anatolyduzenko/AegisVlt/internal/client"
)

type adminFunc func(cmd *cobra.Command, args []string, admin *client.Admin) error

// withAdmin makes a RunE that needs the admin API.
func withAdmin(getenv func(string) string, next adminFunc) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		c, err := newClient(getenv)
		if err != nil {
			return err
		}
		token := getenv("AEGISVLT_ADMIN_TOKEN")
		if token == "" {
			return errors.New("AEGISVLT_ADMIN_TOKEN is not set")
		}
		return next(cmd, args, c.Admin(token))
	}
}

// exactly requires the named arguments. It does not repeat what was given,
// which may be a value by mistake.
func exactly(names ...string) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if len(args) == len(names) {
			return nil
		}
		if len(names) == 0 {
			return fmt.Errorf("%q takes no arguments", cmd.CommandPath())
		}
		return fmt.Errorf("%q takes exactly: %s", cmd.CommandPath(), strings.Join(names, " "))
	}
}

// scope holds the flags that select an environment.
type scope struct {
	project string
	env     string
}

func (s *scope) addProject(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&s.project, "project", "p", "", "project")
	cmd.MarkFlagRequired("project")
}

func (s *scope) addBoth(cmd *cobra.Command) {
	s.addProject(cmd)
	cmd.Flags().StringVarP(&s.env, "env", "e", "", "environment")
	cmd.MarkFlagRequired("env")
}

func (s *scope) printVersion(w io.Writer, version int64) error {
	_, err := fmt.Fprintf(w, "%s/%s is now at version %d\n", s.project, s.env, version)
	return err
}

func projectCommand(getenv func(string) string) *cobra.Command {
	create := &cobra.Command{
		Use:   "create NAME",
		Short: "Create a project",
		Args:  exactly("NAME"),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, args []string, admin *client.Admin) error {
			if err := admin.CreateProject(cmd.Context(), args[0]); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "created project %s\n", args[0])
			return err
		}),
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List projects and their environments",
		Args:  exactly(),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, _ []string, admin *client.Admin) error {
			projects, err := admin.ListProjects(cmd.Context())
			if err != nil {
				return err
			}
			rows := make([][]string, len(projects))
			for i, p := range projects {
				rows[i] = []string{p.Name, joinNames(p.Environments)}
			}
			return printTable(cmd.OutOrStdout(), []string{"PROJECT", "ENVIRONMENTS"}, rows)
		}),
	}
	return group("project", "Manage projects", create, list)
}

func envCommand(getenv func(string) string) *cobra.Command {
	var s scope
	create := &cobra.Command{
		Use:   "create -p PROJECT NAME",
		Short: "Create an environment",
		Args:  exactly("NAME"),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, args []string, admin *client.Admin) error {
			if err := admin.CreateEnvironment(cmd.Context(), s.project, args[0]); err != nil {
				return err
			}
			_, err := fmt.Fprintf(cmd.OutOrStdout(), "created environment %s/%s\n", s.project, args[0])
			return err
		}),
	}
	s.addProject(create)
	return group("env", "Manage environments", create)
}

func secretCommand(getenv func(string) string) *cobra.Command {
	return group("secret", "Manage secrets",
		secretSetCommand(getenv), secretDeleteCommand(getenv), secretListCommand(getenv),
		secretHistoryCommand(getenv), secretRollbackCommand(getenv))
}

// errValueArgument replaces every usage error of "secret set", because the
// wrong argument may be the value.
var errValueArgument = errors.New("usage: aegisvlt secret set -p PROJECT -e ENV NAME [--from-file PATH]; " +
	"the value is read from stdin or the file, never from an argument, which other users of this machine could see")

func secretSetCommand(getenv func(string) string) *cobra.Command {
	var s scope
	var fromFile string
	cmd := &cobra.Command{
		Use:   "set -p PROJECT -e ENV NAME",
		Short: "Set a secret to a value from stdin or a file",
		Long: "Set a secret to a value from stdin or a file.\n\n" +
			"One newline at the end of stdin is removed. A file is stored exactly as it is.",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) != 1 || strings.Contains(args[0], "=") {
				return errValueArgument
			}
			return nil
		},
		RunE: withAdmin(getenv, func(cmd *cobra.Command, args []string, admin *client.Admin) error {
			value, err := promptOrRead(cmd.Context(), cmd.InOrStdin(), cmd.ErrOrStderr(), args[0], fromFile)
			if err != nil {
				return err
			}
			version, err := admin.ChangeSecrets(cmd.Context(), s.project, s.env,
				api.ChangeRequest{Set: map[string]string{args[0]: value}})
			if err != nil {
				return err
			}
			return s.printVersion(cmd.OutOrStdout(), version)
		}),
	}
	s.addBoth(cmd)
	cmd.Flags().StringVar(&fromFile, "from-file", "", "read the value from this file")
	cmd.SetFlagErrorFunc(func(*cobra.Command, error) error { return errValueArgument })
	return cmd
}

func secretDeleteCommand(getenv func(string) string) *cobra.Command {
	var s scope
	cmd := &cobra.Command{
		Use:   "delete -p PROJECT -e ENV NAME...",
		Short: "Delete secrets, in one new version",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) == 0 {
				return errors.New("give at least one secret name")
			}
			return nil
		},
		RunE: withAdmin(getenv, func(cmd *cobra.Command, args []string, admin *client.Admin) error {
			version, err := admin.ChangeSecrets(cmd.Context(), s.project, s.env, api.ChangeRequest{Delete: args})
			if err != nil {
				return err
			}
			return s.printVersion(cmd.OutOrStdout(), version)
		}),
	}
	s.addBoth(cmd)
	return cmd
}

func secretListCommand(getenv func(string) string) *cobra.Command {
	var s scope
	cmd := &cobra.Command{
		Use:   "list -p PROJECT -e ENV",
		Short: "List secret names, and the version that last set each",
		Args:  exactly(),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, _ []string, admin *client.Admin) error {
			secrets, err := admin.ListSecrets(cmd.Context(), s.project, s.env)
			if err != nil {
				return err
			}
			rows := make([][]string, len(secrets))
			for i, secret := range secrets {
				rows[i] = []string{secret.Name, fmt.Sprint(secret.Version)}
			}
			return printTable(cmd.OutOrStdout(), []string{"NAME", "VERSION"}, rows)
		}),
	}
	s.addBoth(cmd)
	return cmd
}

func secretHistoryCommand(getenv func(string) string) *cobra.Command {
	var s scope
	cmd := &cobra.Command{
		Use:   "history -p PROJECT -e ENV",
		Short: "List the versions of an environment, newest first",
		Args:  exactly(),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, _ []string, admin *client.Admin) error {
			versions, err := admin.ListVersions(cmd.Context(), s.project, s.env)
			if err != nil {
				return err
			}
			rows := make([][]string, len(versions))
			for i, v := range versions {
				kind := v.Kind
				if v.RolledBackTo != nil {
					kind = fmt.Sprintf("%s to %d", kind, *v.RolledBackTo)
				}
				rows[i] = []string{fmt.Sprint(v.Version), kind, v.CreatedBy,
					v.CreatedAt.Local().Format(time.RFC3339), joinNames(v.Changed)}
			}
			return printTable(cmd.OutOrStdout(), []string{"VERSION", "KIND", "BY", "AT", "CHANGED"}, rows)
		}),
	}
	s.addBoth(cmd)
	return cmd
}

func secretRollbackCommand(getenv func(string) string) *cobra.Command {
	var s scope
	var to int64
	cmd := &cobra.Command{
		Use:   "rollback -p PROJECT -e ENV --to VERSION",
		Short: "Create a new version with the content of an earlier one",
		Args:  exactly(),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, _ []string, admin *client.Admin) error {
			version, err := admin.Rollback(cmd.Context(), s.project, s.env, to)
			if err != nil {
				return err
			}
			return s.printVersion(cmd.OutOrStdout(), version)
		}),
	}
	s.addBoth(cmd)
	cmd.Flags().Int64Var(&to, "to", 0, "version to restore")
	cmd.MarkFlagRequired("to")
	return cmd
}

func keyCommand(getenv func(string) string) *cobra.Command {
	rewrap := &cobra.Command{
		Use:   "rewrap",
		Short: "Wrap all data keys with the server's active master key",
		Args:  exactly(),
		RunE: withAdmin(getenv, func(cmd *cobra.Command, _ []string, admin *client.Admin) error {
			resp, err := admin.Rewrap(cmd.Context())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "rewrapped %d data keys; the active master key is %s\n",
				resp.Rewrapped, resp.ActiveKey)
			return err
		}),
	}
	return group("key", "Manage master keys", rewrap)
}

func joinNames(names []string) string {
	if len(names) == 0 {
		return "-"
	}
	return strings.Join(names, ", ")
}

func printTable(w io.Writer, header []string, rows [][]string) error {
	table := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	fmt.Fprintln(table, strings.Join(header, "\t"))
	for _, row := range rows {
		fmt.Fprintln(table, strings.Join(row, "\t"))
	}
	return table.Flush()
}
