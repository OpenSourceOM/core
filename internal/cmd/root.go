// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "om",
	Short: "OpenSourceOM CLI — scan cloud accounts and query the security graph",
}

func Execute() error {
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(migrateCmd)
	rootCmd.AddCommand(serveCmd)
	rootCmd.AddCommand(adminCmd)
	rootCmd.AddCommand(tokenCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(connectCmd)
	rootCmd.AddCommand(enrichCmd)
	rootCmd.AddCommand(rulesCmd)
	rootCmd.AddCommand(importCmd)
	rootCmd.AddCommand(identityCmd)
	rootCmd.AddCommand(exportCmd)
	rootCmd.AddCommand(graphCmd)
	rootCmd.AddCommand(pathsCmd)
	return rootCmd.Execute()
}
