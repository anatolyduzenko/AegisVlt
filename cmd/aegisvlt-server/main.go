// Command aegisvlt-server serves the AegisVlt API, and holds the commands
// that need direct access to the database.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"

	"github.com/anatolyduzenko/AegisVlt/internal/admin"
	"github.com/anatolyduzenko/AegisVlt/internal/db"
	"github.com/anatolyduzenko/AegisVlt/internal/envelope"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	// After the first signal, a second one ends the process at once.
	context.AfterFunc(ctx, stop)
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

// run executes one command and returns the exit code.
func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	root := &cobra.Command{
		Use:           "aegisvlt-server",
		Short:         "AegisVlt secrets server",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(serveCommand(getenv), migrateCommand(getenv), keygenCommand(), adminTokenCommand(getenv))
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(stderr, "aegisvlt-server:", err)
		return 1
	}
	return 0
}

// noArgs is cobra.NoArgs, except that it does not repeat the argument, which
// may be a token by mistake.
func noArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("%q takes no arguments, only flags", cmd.CommandPath())
	}
	return nil
}

func serveCommand(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "serve",
		Short: "Serve the API until SIGINT or SIGTERM",
		Long:  "Serve the API until SIGINT or SIGTERM.\n\n" + configHelp,
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := loadConfig(getenv)
			if err != nil {
				return err
			}
			return serve(cmd.Context(), cfg, slog.New(slog.NewJSONHandler(cmd.ErrOrStderr(), nil)))
		},
	}
}

func migrateCommand(getenv func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:   "migrate",
		Short: "Create or update the database schema",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			url, err := databaseURL(getenv)
			if err != nil {
				return err
			}
			return db.Migrate(cmd.Context(), url)
		},
	}
}

func keygenCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "keygen",
		Short: "Print a new master key, as a line for the master key file",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			line, err := envelope.GenerateKeyLine()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), line)
			return err
		},
	}
}

func adminTokenCommand(getenv func(string) string) *cobra.Command {
	group := &cobra.Command{
		Use:   "admin-token",
		Short: "Manage admin tokens",
		// Without this, a misspelled subcommand prints help and succeeds.
		Args: func(*cobra.Command, []string) error { return errors.New(`expected "create" or "revoke"`) },
		RunE: func(*cobra.Command, []string) error { return nil },
	}

	var name, role string
	var ttl time.Duration
	create := &cobra.Command{
		Use:   "create --name NAME",
		Short: "Create an admin token and print it, once",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withDatabase(cmd.Context(), getenv, func(pool *pgxpool.Pool) error {
				token, err := admin.Create(cmd.Context(), pool, name, admin.Role(role), ttl)
				if err != nil {
					return err
				}
				_, err = fmt.Fprintln(cmd.OutOrStdout(), token)
				return err
			})
		},
	}
	create.Flags().StringVar(&name, "name", "", "who or what holds the token")
	create.Flags().StringVar(&role, "role", string(admin.RoleAdmin),
		strings.Join([]string{string(admin.RoleAdmin), string(admin.RoleAuditor)}, " or "))
	create.Flags().DurationVar(&ttl, "ttl", 720*time.Hour, "lifetime")
	create.MarkFlagRequired("name")

	var revoked string
	revoke := &cobra.Command{
		Use:   "revoke --name NAME",
		Short: "Revoke an admin token at once",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withDatabase(cmd.Context(), getenv, func(pool *pgxpool.Pool) error {
				return admin.Revoke(cmd.Context(), pool, revoked)
			})
		},
	}
	revoke.Flags().StringVar(&revoked, "name", "", "the name the token was created with")
	revoke.MarkFlagRequired("name")

	group.AddCommand(create, revoke)
	return group
}

// withDatabase calls next with a pool on a database that has the current
// schema.
func withDatabase(ctx context.Context, getenv func(string) string, next func(*pgxpool.Pool) error) error {
	url, err := databaseURL(getenv)
	if err != nil {
		return err
	}
	pool, err := db.Open(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := db.CheckSchema(ctx, pool); err != nil {
		return err
	}
	return next(pool)
}
