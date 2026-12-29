//go:build !linux && !darwin

package main

import (
	"errors"

	"github.com/spf13/cobra"
)

func runCommand(func(string) string) *cobra.Command {
	return &cobra.Command{
		Use:                "run",
		Short:              "Run a command with secrets (Linux and macOS only)",
		DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return errors.New(`"aegisvlt run" works on Linux and macOS only`)
		},
	}
}
