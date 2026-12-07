// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"

	"github.com/OpenSourceOM/core/internal/prowler"
	"github.com/spf13/cobra"
)

var importCmd = &cobra.Command{
	Use:   "import",
	Short: "Import findings from another scanner",
}

var importProwlerCmd = &cobra.Command{
	Use:   "prowler <file.ocsf.json>...",
	Short: "Rescore Prowler FAIL findings onto AWS resources already in the graph",
	Long: `Read Prowler JSON-OCSF files and attach FAIL findings to S3 buckets, EC2 instances, IAM users, and IAM roles from om scan aws.

PASS and MANUAL results are counted and skipped. A FAIL whose resource is not already in the graph is counted and skipped. The command does not create inventory nodes.

The files replace Prowler findings for every AWS account they mention. Import the full report for each account. A file that does not parse writes nothing.

  prowler aws --status FAIL --output-formats json-ocsf
  om import prowler output/*.ocsf.json`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cfg := loadConfig()
		store, err := openGraphStore(cmd.Context(), cfg)
		if err != nil {
			return err
		}
		defer store.Close()

		summary, err := prowler.Import(cmd.Context(), store, args)
		if err != nil {
			return err
		}
		fmt.Fprint(cmd.OutOrStdout(), summary.String())
		return nil
	},
}

func init() {
	importCmd.AddCommand(importProwlerCmd)
}
