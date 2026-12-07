// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	awscol "github.com/OpenSourceOM/core/internal/collectors/aws"
	"github.com/OpenSourceOM/core/internal/config"
	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/workload"
	awsv "github.com/OpenSourceOM/core/internal/workload/aws"
	azurev "github.com/OpenSourceOM/core/internal/workload/azure"
	gcpv "github.com/OpenSourceOM/core/internal/workload/gcp"
	"github.com/spf13/cobra"
)

var (
	awsFSTimeout   time.Duration
	azureFSTimeout time.Duration
	azureFSCreds   string
	gcpFSTimeout   time.Duration
)

var scanWorkloadFSCmd = &cobra.Command{
	Use:   "fs",
	Short: "Inventory packages on shared filesystems",
	Long: `Inventory packages on shared filesystems.

Each cloud is its own command: "om scan workload fs aws", "om scan workload fs azure", and "om scan workload fs gcp". Each reads EFS, Azure Files, or Filestore mounts recorded by the root-volume scan and adds those package identifiers to the workloads that mount them. Run it as root on a worker that can already reach the filesystem. The command does not create a mount target, a private endpoint, or a VPC authorization.`,
}

var scanWorkloadFSAWSCmd = &cobra.Command{
	Use:   "aws",
	Short: "Inventory packages on EFS filesystems",
	Long:  workloadFSAWSLong(),
	RunE:  runScanWorkloadFSAWS,
}

var scanWorkloadFSAzureCmd = &cobra.Command{
	Use:   "azure",
	Short: "Inventory packages on Azure Files shares",
	Long:  workloadFSAzureLong(),
	RunE:  runScanWorkloadFSAzure,
}

var scanWorkloadFSGCPCmd = &cobra.Command{
	Use:   "gcp",
	Short: "Inventory packages on Filestore instances",
	Long:  workloadFSGCPLong(),
	RunE:  runScanWorkloadFSGCP,
}

func workloadFSAWSLong() string {
	return `Inventory packages on EFS filesystems recorded for workloads in this AWS account and region.

Run it as root on an EC2 instance in the account being scanned, in a VPC that already has a mount target. Run "om scan workload aws" first. That command records EFS mounts from fstab and systemd units. This command mounts each filesystem once, read-only, and adds CPE 2.3 names and package URLs to every workload that lists it. Packages already stored stay. A later root-volume scan replaces packages, so run this command again after that.

A filesystem with no mount target in this VPC is skipped. This command does not create one. File contents stay off the graph. A private key, AWS access key, GCP service account, or Azure storage key on that storage becomes a finding with its kind and path. The secret value is not stored.

IAM actions:
  ` + strings.Join(awsv.FilesystemPermissions, "\n  ")
}

func workloadFSAzureLong() string {
	return `Inventory packages on Azure Files shares recorded for workloads in this subscription and region.

Run it as root on an Azure VM in the subscription being scanned, on a network that can already reach the share. Run "om scan workload azure" first. An NFS share is mounted read-only. An SMB share needs --cifs-credentials, a file mount can read. That path is not stored. This command does not create a private endpoint.

A later root-volume scan replaces packages, so run this command again after that. File contents stay off the graph. A private key, AWS access key, GCP service account, or Azure storage key on that storage becomes a finding with its kind and path. The secret value is not stored.

Azure RBAC actions:
  ` + strings.Join(azurev.FilesystemPermissions, "\n  ")
}

func workloadFSGCPLong() string {
	return `Inventory packages on Filestore instances recorded for workloads in this project and region.

Run it as root on a GCE instance in the project being scanned, on the VPC the instance is already authorized for. Run "om scan workload gcp" first. A Filestore instance on another VPC is skipped. This command does not add a network.

A later root-volume scan replaces packages, so run this command again after that. File contents stay off the graph. A private key, AWS access key, GCP service account, or Azure storage key on that storage becomes a finding with its kind and path. The secret value is not stored.

IAM permissions:
  ` + strings.Join(gcpv.FilesystemPermissions, "\n  ")
}

func runScanWorkloadFSAWS(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("om scan workload fs aws mounts the filesystem and must run as root on the worker")
	}
	cfg := loadConfig()
	ctx := cmd.Context()
	worker, err := awsv.LookupWorker(ctx)
	if err != nil {
		return err
	}
	if err := awsv.CheckRegion(worker.Region, cfg.AWSRegion); err != nil {
		return err
	}
	collector, err := awscol.NewCollector(ctx, cfg.AWSRegion)
	if err != nil {
		return err
	}
	store, uses, err := loadFilesystemUses(ctx, cfg, collector.AccountID, cfg.AWSRegion, "om scan workload aws")
	if err != nil || uses == nil {
		return err
	}
	defer store.Close()
	scanner, err := awsv.NewFilesystemScanner(ctx, cfg.AWSRegion, worker)
	if err != nil {
		return err
	}
	scanner.Timeout = awsFSTimeout
	scanner.Mount = workload.MountReadOnlyNFS
	scanner.Walk = workload.WalkFS
	scanner.Secrets = workload.ScanSecrets
	scanner.OnStart = func(ref string) { fmt.Printf("%s: mounting\n", ref) }
	wrote := 0
	err = scanner.Scan(ctx, uses, func(res awsv.FilesystemResult) error {
		n, err := mergeFilesystemPackages(ctx, store, res.Ref, res.Skipped, res.WorkloadIDs, res.Packages, res.Secrets, res.SecretsRead)
		wrote += n
		return err
	})
	fmt.Printf("Stored packages from shared filesystems on %d workloads.\n", wrote)
	return err
}

func runScanWorkloadFSAzure(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("om scan workload fs azure mounts the filesystem and must run as root on the worker")
	}
	cfg := loadConfig()
	if cfg.AzureSubscriptionID == "" {
		return fmt.Errorf("AZURE_SUBSCRIPTION_ID is required")
	}
	ctx := cmd.Context()
	worker, err := azurev.LookupWorker(ctx)
	if err != nil {
		return err
	}
	if !strings.EqualFold(worker.SubscriptionID, cfg.AzureSubscriptionID) {
		return fmt.Errorf("this VM is in subscription %s; set AZURE_SUBSCRIPTION_ID=%s", worker.SubscriptionID, worker.SubscriptionID)
	}
	if azurev.ScanLocation(worker.Location) != azurev.ScanLocation(cfg.AzureLocation) {
		return fmt.Errorf("this VM is in %s; set AZURE_LOCATION=%s", worker.Location, worker.Location)
	}
	store, uses, err := loadFilesystemUses(ctx, cfg, cfg.AzureSubscriptionID, cfg.AzureLocation, "om scan workload azure")
	if err != nil || uses == nil {
		return err
	}
	defer store.Close()
	scanner, err := azurev.NewFilesystemScanner(cfg.AzureSubscriptionID)
	if err != nil {
		return err
	}
	scanner.Credentials = azureFSCreds
	scanner.Timeout = azureFSTimeout
	scanner.MountNFS = workload.MountReadOnlyNFS
	scanner.MountCIFS = workload.MountReadOnlyCIFS
	scanner.Walk = workload.WalkFS
	scanner.Secrets = workload.ScanSecrets
	scanner.OnStart = func(ref string) { fmt.Printf("%s: mounting\n", ref) }
	wrote := 0
	err = scanner.Scan(ctx, uses, func(res azurev.FilesystemResult) error {
		n, err := mergeFilesystemPackages(ctx, store, res.Ref, res.Skipped, res.WorkloadIDs, res.Packages, res.Secrets, res.SecretsRead)
		wrote += n
		return err
	})
	fmt.Printf("Stored packages from shared filesystems on %d workloads.\n", wrote)
	return err
}

func runScanWorkloadFSGCP(cmd *cobra.Command, args []string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("om scan workload fs gcp mounts the filesystem and must run as root on the worker")
	}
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
	if worker.ProjectID != cfg.GCPProjectID {
		return fmt.Errorf("this instance is in project %s; set GCP_PROJECT_ID=%s", worker.ProjectID, worker.ProjectID)
	}
	if worker.Region() != cfg.GCPRegion {
		return fmt.Errorf("this instance is in %s; set GCP_REGION=%s", worker.Region(), worker.Region())
	}
	network, err := gcpv.LookupNetwork(ctx)
	if err != nil {
		return err
	}
	store, uses, err := loadFilesystemUses(ctx, cfg, cfg.GCPProjectID, cfg.GCPRegion, "om scan workload gcp")
	if err != nil || uses == nil {
		return err
	}
	defer store.Close()
	scanner, err := gcpv.NewFilesystemScanner(ctx, cfg.GCPProjectID, network)
	if err != nil {
		return err
	}
	scanner.Timeout = gcpFSTimeout
	scanner.Mount = workload.MountReadOnlyNFS
	scanner.Walk = workload.WalkFS
	scanner.Secrets = workload.ScanSecrets
	scanner.OnStart = func(ref string) { fmt.Printf("%s: mounting\n", ref) }
	wrote := 0
	err = scanner.Scan(ctx, uses, func(res gcpv.FilesystemResult) error {
		n, err := mergeFilesystemPackages(ctx, store, res.Ref, res.Skipped, res.WorkloadIDs, res.Packages, res.Secrets, res.SecretsRead)
		wrote += n
		return err
	})
	fmt.Printf("Stored packages from shared filesystems on %d workloads.\n", wrote)
	return err
}

func loadFilesystemUses(ctx context.Context, cfg config.Config, accountID, region, first string) (*graph.Store, []workload.FilesystemUse, error) {
	store, err := openGraphStore(ctx, cfg)
	if err != nil {
		return nil, nil, err
	}
	listed, err := store.ListWorkloadFilesystems(ctx, accountID, region)
	if err != nil {
		store.Close()
		return nil, nil, err
	}
	if len(listed) == 0 {
		store.Close()
		fmt.Printf("No shared filesystems are recorded. Run %s first.\n", first)
		return nil, nil, nil
	}
	uses := make([]workload.FilesystemUse, len(listed))
	for i, item := range listed {
		uses[i] = workload.FilesystemUse{WorkloadID: item.ID, Name: item.Name, Refs: item.Refs}
	}
	return store, uses, nil
}

func mergeFilesystemPackages(ctx context.Context, store *graph.Store, ref, skipped string, ids, packages []string, secrets []workload.Secret, read bool) (int, error) {
	if skipped != "" {
		fmt.Printf("%s: skipped (%s)\n", ref, skipped)
	}
	var failed []error
	wrote := 0
	for _, id := range ids {
		if skipped == "" {
			if err := store.MergeWorkloadPackages(ctx, id, packages); err != nil {
				failed = append(failed, err)
				continue
			}
			fmt.Printf("%s: %d package identifiers on %s\n", ref, len(packages), id)
			wrote++
		}
		if err := storeSecrets(ctx, store, id, id, workload.SecretSourceFilesystem(ref), secrets, read); err != nil {
			failed = append(failed, err)
		}
	}
	return wrote, errors.Join(failed...)
}

func storeSharedFilesystems(ctx context.Context, store *graph.Store, id string, refs []string, replace bool) error {
	if refs == nil {
		return nil
	}
	if replace {
		return store.SetWorkloadFilesystems(ctx, id, refs)
	}
	if len(refs) == 0 {
		return nil
	}
	return store.MergeWorkloadFilesystems(ctx, id, refs)
}

func init() {
	scanWorkloadFSAWSCmd.Flags().DurationVar(&awsFSTimeout, "timeout", 10*time.Minute, "time limit for each filesystem")
	scanWorkloadFSAzureCmd.Flags().DurationVar(&azureFSTimeout, "timeout", 10*time.Minute, "time limit for each filesystem")
	scanWorkloadFSAzureCmd.Flags().StringVar(&azureFSCreds, "cifs-credentials", "", "absolute path of an SMB credentials file mount can read; the path is not stored")
	scanWorkloadFSGCPCmd.Flags().DurationVar(&gcpFSTimeout, "timeout", 10*time.Minute, "time limit for each filesystem")
	scanWorkloadFSCmd.AddCommand(scanWorkloadFSAWSCmd, scanWorkloadFSAzureCmd, scanWorkloadFSGCPCmd)
	scanWorkloadCmd.AddCommand(scanWorkloadFSCmd)
}
