// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import "github.com/spf13/cobra"

var scanWorkloadCmd = &cobra.Command{
	Use:   "workload",
	Short: "Inventory packages on workload storage",
	Long: `Inventory packages on workload storage.

Root volumes are "om scan workload aws", "om scan workload azure", and "om scan workload gcp". Boot images are "om scan workload image aws", "om scan workload image azure", and "om scan workload image gcp". Each of those runs as root on a worker in a scanner account, subscription, or project. It assumes a role in the account being scanned, shares a snapshot, and mounts the copy on the worker. Container layers are "om scan workload container". Function bundles are "om scan workload function aws", "om scan workload function azure", and "om scan workload function gcp". Those do not attach a volume. Shared filesystems are "om scan workload fs aws", "om scan workload fs azure", and "om scan workload fs gcp". Those run as root on a worker that can already mount the filesystem. Each of these reads also records a finding for a private key, AWS access key, GCP service account, or Azure storage key. The finding stores the kind and the path. The secret value is not stored. om scan aws, om scan azure, and om scan gcp stay read-only. The grants for the volume scans are in deploy/connect.`,
}

func init() {
	scanCmd.AddCommand(scanWorkloadCmd)
}
