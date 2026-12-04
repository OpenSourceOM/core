// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/OpenSourceOM/core/internal/graph"
	"github.com/OpenSourceOM/core/internal/workload"
	"github.com/spf13/cobra"
)

var (
	containerTimeout time.Duration
	containerImages  []string
	containerCluster string
)

var scanWorkloadContainerCmd = &cobra.Command{
	Use:   "container",
	Short: "Inventory packages in container image layers",
	Long: `Inventory packages in container image layers already stored by om scan k8s.

The command fetches each image once, walks the layers, and adds those CPE 2.3 names and package URLs to packages on every Kubernetes workload that lists the image. The images list stays. It does not attach a volume and does not need to run as root. Layer bytes are deleted after the walk. The graph stores package identifiers only. A private key, AWS access key, GCP service account, or Azure storage key in a layer becomes a finding with its kind and path. The secret value is not stored.

Registry credentials stay in the operator environment. A private registry uses an auth entry in the docker config (DOCKER_CONFIG, or ~/.docker/config.json). Credential helpers in that file are not run. An ECR registry uses the AWS credential chain, which needs ecr:GetAuthorizationToken. The token is not stored. Public images need no credentials.

A package already stored on the workload stays, including one this image does not contain. om scan k8s stays a read-only API scan and keeps packages already stored. Run om scan k8s first so the pod nodes and image refs exist. Shared filesystems are "om scan workload fs".

zstd layers and foreign layers are skipped.`,
	RunE: runScanWorkloadContainer,
}

func runScanWorkloadContainer(cmd *cobra.Command, args []string) error {
	cfg := loadConfig()
	ctx := cmd.Context()
	store, err := openGraphStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer store.Close()

	type hit struct {
		id   string
		name string
	}
	byImage := map[string][]hit{}
	err = store.ForEachNode(ctx, graph.NodeWorkload, func(node graph.Node) error {
		if node.Provider != "kubernetes" {
			return nil
		}
		if containerCluster != "" && node.AccountID != containerCluster {
			return nil
		}
		for _, ref := range workload.ImageRefs(node.Properties) {
			byImage[ref] = append(byImage[ref], hit{id: node.ID, name: node.Name})
		}
		return nil
	})
	if err != nil {
		return err
	}
	if len(containerImages) > 0 {
		filtered := map[string][]hit{}
		for _, ref := range containerImages {
			hits, ok := byImage[ref]
			if !ok {
				return fmt.Errorf("image %s is not on a kubernetes workload", ref)
			}
			filtered[ref] = hits
		}
		byImage = filtered
	}
	refs := make([]string, 0, len(byImage))
	for ref := range byImage {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	registry := workload.NewRegistry()
	timeout := containerTimeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var failed []error
	wrote := 0
	for _, ref := range refs {
		fmt.Printf("%s: reading image layers\n", ref)
		ictx, cancel := context.WithTimeout(ctx, timeout)
		contents, err := registry.Read(ictx, ref)
		cancel()
		if err != nil {
			if reason, ok := workload.Reason(err); ok {
				fmt.Printf("%s: skipped (%s)\n", ref, reason)
				continue
			}
			failed = append(failed, err)
			fmt.Printf("%s: %s\n", ref, err)
			continue
		}
		for _, item := range byImage[ref] {
			label := workloadLabel(item.id, item.name)
			if len(contents.Packages) > 0 {
				if err := store.MergeWorkloadPackages(ctx, item.id, contents.Packages); err != nil {
					failed = append(failed, err)
					continue
				}
				fmt.Printf("%s: %d package identifiers\n", label, len(contents.Packages))
				wrote++
			}
			if err := storeSecrets(ctx, store, label, item.id, workload.SecretSourceContainer(ref), contents.Secrets, true); err != nil {
				failed = append(failed, err)
			}
		}
	}
	fmt.Printf("Stored packages on %d workloads.\n", wrote)
	return errors.Join(failed...)
}

func init() {
	scanWorkloadContainerCmd.Flags().DurationVar(&containerTimeout, "timeout", 10*time.Minute, "time limit for each image")
	scanWorkloadContainerCmd.Flags().StringArrayVar(&containerImages, "image", nil, "image reference (repeat to scan several; the default is every image on a kubernetes workload)")
	scanWorkloadContainerCmd.Flags().StringVar(&containerCluster, "cluster", "", "limit the scan to workloads from this K8S_CLUSTER account id")
	scanWorkloadCmd.AddCommand(scanWorkloadContainerCmd)
}
