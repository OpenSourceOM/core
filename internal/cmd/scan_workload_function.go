// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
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
	awsFunctionTimeout   time.Duration
	awsFunctions         []string
	azureFunctionTimeout time.Duration
	azureFunctions       []string
	gcpFunctionTimeout   time.Duration
	gcpFunctions         []string
)

var scanWorkloadFunctionCmd = &cobra.Command{
	Use:   "function",
	Short: "Inventory packages in function bundles",
	Long: `Inventory packages in function bundles.

Each cloud is its own command: "om scan workload function aws", "om scan workload function azure", and "om scan workload function gcp". Each writes a workload for the function and stores package identifiers from the deployment package or container image. No volume is attached. Bundle bytes are deleted after the walk. om scan aws, om scan azure, and om scan gcp stay read-only and leave these workloads in place.`,
}

var scanWorkloadFunctionAWSCmd = &cobra.Command{
	Use:   "aws",
	Short: "Inventory packages in Lambda deployment packages",
	Long:  workloadFunctionAWSLong(),
	RunE:  runScanWorkloadFunctionAWS,
}

var scanWorkloadFunctionAzureCmd = &cobra.Command{
	Use:   "azure",
	Short: "Inventory packages in Azure Functions bundles",
	Long:  workloadFunctionAzureLong(),
	RunE:  runScanWorkloadFunctionAzure,
}

var scanWorkloadFunctionGCPCmd = &cobra.Command{
	Use:   "gcp",
	Short: "Inventory packages in Cloud Functions source bundles",
	Long:  workloadFunctionGCPLong(),
	RunE:  runScanWorkloadFunctionGCP,
}

func workloadFunctionAWSLong() string {
	return `Inventory packages on Lambda functions in the current AWS account and region.

The command lists functions in AWS_REGION, downloads each zip deployment package or reads the function's container image, and writes CPE 2.3 names and package URLs onto a workload for that function. It does not attach a volume and does not need to run as root. The package bytes are deleted after the walk. A private key, AWS access key, GCP service account, or Azure storage key in the bundle becomes a finding with its kind and path. The secret value is not stored. The presigned URL and the function's environment variables are not stored.

A later om scan aws leaves the function workload and its packages in place. A full run of this command removes function workloads in this region that no longer exist. --function updates the named functions and leaves the others.

The graph id is aws:<account>:AWS_REGION:workload:function/<name>.

IAM actions:
  ` + strings.Join(awsv.FunctionPermissions, "\n  ")
}

func workloadFunctionAzureLong() string {
	return `Inventory packages on function apps in the current Azure subscription.

The command lists function apps in AZURE_LOCATION. A WEBSITE_RUN_FROM_PACKAGE URL is downloaded. A function that runs from a container image is read as an image. Other app settings are not stored. It does not attach a volume and does not need to run as root. Package bytes are deleted after the walk. A private key, AWS access key, GCP service account, or Azure storage key in the bundle becomes a finding with its kind and path. The secret value is not stored.

A later om scan azure leaves the function workload and its packages in place. A full run of this command removes function workloads in this region that no longer exist. --function updates the named functions and leaves the others.

The graph id is azure:<AZURE_SUBSCRIPTION_ID>:<location>:workload:function/<resource group>/<name>.

Azure RBAC actions:
  ` + strings.Join(azurev.FunctionPermissions, "\n  ")
}

func workloadFunctionGCPLong() string {
	return `Inventory packages on Cloud Functions in the current GCP project.

The command lists functions in GCP_REGION. A source object in Cloud Storage is downloaded. A repository source is skipped. It does not attach a volume and does not need to run as root. Source bytes are deleted after the walk. A private key, AWS access key, GCP service account, or Azure storage key in the bundle becomes a finding with its kind and path. The secret value is not stored.

A later om scan gcp leaves the function workload and its packages in place. A full run of this command removes function workloads in this region that no longer exist. --function updates the named functions and leaves the others.

The graph id is gcp:<GCP_PROJECT_ID>:GCP_REGION:workload:function/<name>.

IAM permissions:
  ` + strings.Join(gcpv.FunctionPermissions, "\n  ")
}

func runScanWorkloadFunctionAWS(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	ctx := cmd.Context()
	collector, err := awscol.NewCollector(ctx, cfg.AWSRegion)
	if err != nil {
		return err
	}
	source, err := awsv.NewFunctions(ctx, cfg.AWSRegion, collector.AccountID)
	if err != nil {
		return err
	}
	return runFunctionScan(ctx, cfg, collector.AccountID, cfg.AWSRegion, source, functionReaders(awsFunctionTimeout, false), awsFunctions)
}

func runScanWorkloadFunctionAzure(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	if cfg.AzureSubscriptionID == "" {
		return fmt.Errorf("AZURE_SUBSCRIPTION_ID is required")
	}
	source, err := azurev.NewFunctions(cfg.AzureSubscriptionID, cfg.AzureLocation)
	if err != nil {
		return err
	}
	return runFunctionScan(cmd.Context(), cfg, cfg.AzureSubscriptionID, azurev.ScanLocation(cfg.AzureLocation), source, functionReaders(azureFunctionTimeout, false), azureFunctions)
}

func runScanWorkloadFunctionGCP(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	if cfg.GCPProjectID == "" {
		return fmt.Errorf("GCP_PROJECT_ID is required")
	}
	source, err := gcpv.NewFunctions(cmd.Context(), cfg.GCPProjectID, cfg.GCPRegion)
	if err != nil {
		return err
	}
	return runFunctionScan(cmd.Context(), cfg, cfg.GCPProjectID, cfg.GCPRegion, source, functionReaders(gcpFunctionTimeout, true), gcpFunctions)
}

func functionReaders(timeout time.Duration, gcs bool) workload.FunctionReaders {
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	readers := workload.FunctionReaders{
		Zip: func(ctx context.Context, rawURL string) (workload.Contents, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return workload.ReadBundle(ctx, nil, rawURL)
		},
		Image: func(ctx context.Context, ref string) (workload.Contents, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return workload.ReadImage(ctx, ref)
		},
	}
	if gcs {
		readers.Object = func(ctx context.Context, bucket, object string) (workload.Contents, error) {
			ctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			return gcpv.ReadObject(ctx, bucket, object)
		}
	}
	return readers
}

func runFunctionScan(ctx context.Context, cfg config.Config, account, region string, source workload.FunctionSource, readers workload.FunctionReaders, only []string) error {
	store, err := openGraphStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	results, scanErr := workload.ScanFunctions(ctx, source, readers, only)
	if scanErr != nil && len(results) == 0 {
		return scanErr
	}
	nodes := make([]graph.Node, 0, len(results))
	wrote := 0
	for _, result := range results {
		nodes = append(nodes, result.Node)
		if result.Skipped != "" {
			fmt.Printf("%s: skipped (%s)\n", result.Label, result.Skipped)
			continue
		}
		fmt.Printf("%s: %d package identifiers\n", result.Label, packageCount(result.Node))
		wrote++
	}
	if len(only) == 0 {
		err = store.ReplaceFunctionWorkloads(ctx, account, region, nodes)
	} else if len(nodes) > 0 {
		err = store.UpsertBatch(ctx, graph.Batch{Nodes: nodes})
	}
	if err == nil {
		for _, result := range results {
			if secretErr := storeSecrets(ctx, store, result.Label, result.Node.ID, workload.SecretSourceFunction, result.Secrets, result.SecretsRead); secretErr != nil {
				err = errors.Join(err, secretErr)
			}
		}
	}
	fmt.Printf("Stored packages on %d workloads.\n", wrote)
	return errors.Join(scanErr, err)
}

func packageCount(node graph.Node) int {
	switch items := node.Properties["packages"].(type) {
	case []string:
		return len(items)
	default:
		return 0
	}
}

func init() {
	scanWorkloadFunctionAWSCmd.Flags().DurationVar(&awsFunctionTimeout, "timeout", 10*time.Minute, "time limit for each function")
	scanWorkloadFunctionAWSCmd.Flags().StringArrayVar(&awsFunctions, "function", nil, "function name (repeat to scan several; the default is every function in this region)")
	scanWorkloadFunctionAzureCmd.Flags().DurationVar(&azureFunctionTimeout, "timeout", 10*time.Minute, "time limit for each function")
	scanWorkloadFunctionAzureCmd.Flags().StringArrayVar(&azureFunctions, "function", nil, "function app name (repeat to scan several; the default is every function app in this region)")
	scanWorkloadFunctionGCPCmd.Flags().DurationVar(&gcpFunctionTimeout, "timeout", 10*time.Minute, "time limit for each function")
	scanWorkloadFunctionGCPCmd.Flags().StringArrayVar(&gcpFunctions, "function", nil, "function name (repeat to scan several; the default is every function in this region)")
	scanWorkloadFunctionCmd.AddCommand(scanWorkloadFunctionAWSCmd, scanWorkloadFunctionAzureCmd, scanWorkloadFunctionGCPCmd)
	scanWorkloadCmd.AddCommand(scanWorkloadFunctionCmd)
}
