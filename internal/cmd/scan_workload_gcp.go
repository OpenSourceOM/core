// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"fmt"
	"os"
	"time"

	gcpcol "github.com/OpenSourceOM/core/internal/collectors/gcp"
	"github.com/OpenSourceOM/core/internal/workload"
	gcpv "github.com/OpenSourceOM/core/internal/workload/gcp"
	"github.com/spf13/cobra"
)

var (
	gcpWorkloadTimeout   time.Duration
	gcpWorkloadInstances []string
)

var scanWorkloadGCPCmd = &cobra.Command{
	Use:   "gcp",
	Short: "Inventory packages on GCE Linux boot disks",
	Long:  workloadGCPLong(),
	RunE:  runScanWorkloadGCP,
}

func workloadGCPLong() string {
	return `Inventory packages on Linux boot disks in a production GCP project.

Run it as root on a GCE instance in the scanner project, in the same region. GCP_PROJECT_ID is the production project. The grants are in deploy/connect/gcp. The command snapshots each persistent boot disk in this instance's region, creates a disk from that snapshot in this instance's zone, attaches it read-only, and mounts it read-only. It writes CPE 2.3 names and package URLs onto the workload node from om scan gcp, then deletes the snapshot and the disk, including when a read fails. File contents stay off the graph. A private key, AWS access key, GCP service account, or Azure storage key on that storage becomes a finding with its kind and path. The secret value is not stored.

om scan gcp stays a read-only API scan. A later om scan gcp keeps packages already stored on the workload. Snapshots and disks are labeled opensourceom-scan=workload, which is how to find one left behind by a killed process. Label keys cannot contain a colon.

This command reads Linux boot disks. Windows instances are skipped. Local SSD boot disks, customer-supplied encryption keys, LVM, and extra disks are skipped. Instances in another region are skipped; run the command on an instance in that region. Boot images are "om scan workload image gcp". Shared filesystems listed in fstab or a systemd mount unit are recorded for "om scan workload fs gcp". Run that after this command. A later run of this command replaces packages, so run the filesystem scan again afterwards.

The graph id matches om scan gcp: gcp:<GCP_PROJECT_ID>:<zone>:workload:<instance name>.

` + granted("Production role", gcpv.Permissions) + "\n\n" + granted("Scanner role", gcpv.WorkerPermissions)
}

func runScanWorkloadGCP(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	if cfg.GCPProjectID == "" {
		return fmt.Errorf("GCP_PROJECT_ID is required")
	}
	ctx := cmd.Context()
	worker, err := gcpv.LookupWorker(ctx)
	if err != nil {
		return err
	}
	if err := gcpv.CheckProject(worker.ProjectID, cfg.GCPProjectID); err != nil {
		return err
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("om scan workload gcp mounts the snapshot and must run as root on the worker")
	}

	store, err := openGraphStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	prod, scannerClient, err := gcpClients(ctx, cfg.GCPProjectID, worker.ProjectID)
	if err != nil {
		return err
	}
	var disk gcpv.API
	project := ""
	if scannerClient != nil {
		disk = scannerClient
		project = cfg.GCPProjectID
	}
	scanner := &gcpv.Scanner{
		API:         prod,
		Disk:        disk,
		ProdProject: project,
		Worker: gcpv.Worker{
			Name:      worker.Name,
			ProjectID: worker.ProjectID,
			Zone:      worker.Zone,
		},
		Only:        gcpWorkloadInstances,
		Timeout:     gcpWorkloadTimeout,
		Mount:       gcpv.NewGuest().MountReadOnly,
		Walk:        workload.Walk,
		Secrets:     workload.ScanSecrets,
		Filesystems: workload.SharedFilesystems,
		OnStart: func(name, zone string) {
			fmt.Printf("%s: snapshotting the boot disk\n", zone+"/"+name)
		},
	}
	wrote := 0
	err = scanner.Scan(ctx, func(res gcpv.Result) error {
		label := zoneLabel(res.Zone, res.Name)
		nodeID := gcpcol.WorkloadNodeID(cfg.GCPProjectID, res.Zone, res.Name)
		if res.Skipped != "" {
			fmt.Printf("%s: skipped (%s)\n", label, res.Skipped)
			return storeSecrets(ctx, store, label, nodeID, workload.SecretSourceVolume, res.Secrets, res.SecretsRead)
		}
		if err := store.SetWorkloadPackages(ctx, nodeID, res.Packages); err != nil {
			return err
		}
		if err := storeSharedFilesystems(ctx, store, nodeID, res.Filesystems, true); err != nil {
			return err
		}
		fmt.Printf("%s: %d package identifiers\n", label, len(res.Packages))
		if len(res.Filesystems) > 0 {
			fmt.Printf("%s: %d shared filesystems\n", label, len(res.Filesystems))
		}
		if err := storeSecrets(ctx, store, label, nodeID, workload.SecretSourceVolume, res.Secrets, res.SecretsRead); err != nil {
			return err
		}
		wrote++
		return nil
	})
	fmt.Printf("Stored packages on %d workloads.\n", wrote)
	return err
}

func zoneLabel(zone, name string) string {
	if zone == "" {
		return name
	}
	return zone + "/" + name
}

func init() {
	scanWorkloadGCPCmd.Flags().DurationVar(&gcpWorkloadTimeout, "timeout", 30*time.Minute, "time limit for each instance")
	scanWorkloadGCPCmd.Flags().StringArrayVar(&gcpWorkloadInstances, "instance", nil, "instance name or zone/name (repeat to scan several; the default is every instance in this region)")
	scanWorkloadCmd.AddCommand(scanWorkloadGCPCmd)
}
