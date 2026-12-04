// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"cloud.google.com/go/compute/metadata"
	"github.com/OpenSourceOM/core/internal/workload"
	"google.golang.org/api/file/v1"
	"google.golang.org/api/option"
)

// FilesystemPermissions are the IAM permissions for listing Filestore the
// workloads already mount. Updating an authorized network is not one of them.
var FilesystemPermissions = []string{
	"file.instances.list",
}

// FilesystemResult is one Filestore export after it has been unmounted.
type FilesystemResult struct {
	Ref         string
	Packages    []string
	Secrets     []workload.Secret
	SecretsRead bool
	WorkloadIDs []string
	Names       []string
	Skipped     string
}

// FilestoreShare is one export on a Filestore instance.
type FilestoreShare struct {
	IP      string
	Share   string
	Network string
}

type filestoreAPI interface {
	List(ctx context.Context) ([]FilestoreShare, error)
}

// FilesystemScanner mounts Filestore exports already recorded on workloads.
// It does not add the worker's VPC to the instance.
type FilesystemScanner struct {
	API           filestoreAPI
	WorkerNetwork string
	Timeout       time.Duration
	Mount         func(ctx context.Context, source string) (root string, cleanup func() error, err error)
	Walk          func(root string) ([]string, error)
	Secrets       func(root string) ([]workload.Secret, error)
	OnStart       func(ref string)
}

// NewFilesystemScanner uses application default credentials.
func NewFilesystemScanner(ctx context.Context, projectID, network string) (*FilesystemScanner, error) {
	svc, err := file.NewService(ctx, option.WithScopes(file.CloudPlatformScope))
	if err != nil {
		return nil, fmt.Errorf("filestore client: %w", err)
	}
	return &FilesystemScanner{
		API:           &fileClient{svc: svc, project: projectID},
		WorkerNetwork: network,
	}, nil
}

// LookupNetwork reads the VPC of the instance this command runs on.
func LookupNetwork(ctx context.Context) (string, error) {
	if !metadata.OnGCEWithContext(ctx) {
		return "", fmt.Errorf("om scan workload fs gcp runs on a GCE instance in the project being scanned")
	}
	network, err := metadata.GetWithContext(ctx, "instance/network-interfaces/0/network")
	if err != nil {
		return "", fmt.Errorf("read VPC network: %w", err)
	}
	network = strings.TrimSpace(network)
	if networkName(network) == "" {
		return "", fmt.Errorf("instance metadata is missing the VPC network")
	}
	return network, nil
}

// Scan reads each Filestore reference once and calls write after it is unmounted.
func (s *FilesystemScanner) Scan(ctx context.Context, uses []workload.FilesystemUse, write func(FilesystemResult) error) error {
	if s.API == nil || s.Mount == nil || s.Walk == nil {
		return fmt.Errorf("filesystem scan is missing a Filestore client, mount, or package walker")
	}
	if networkName(s.WorkerNetwork) == "" {
		return fmt.Errorf("worker VPC network is required")
	}
	shares, err := s.API.List(ctx)
	if err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var failed []error
	for _, ref := range workload.FilesystemRefs(uses, workload.KindNFS) {
		ictx, cancel := context.WithTimeout(ctx, timeout)
		res, scanErr := s.scanOne(ictx, ref, uses, shares)
		cancel()
		if scanErr != nil {
			failed = append(failed, scanErr)
			continue
		}
		if write != nil {
			if err := write(res); err != nil {
				failed = append(failed, fmt.Errorf("%s: %w", ref, err))
			}
		}
	}
	return errors.Join(failed...)
}

func (s *FilesystemScanner) scanOne(ctx context.Context, ref string, uses []workload.FilesystemUse, shares []FilestoreShare) (FilesystemResult, error) {
	res := FilesystemResult{Ref: ref}
	res.WorkloadIDs, res.Names = workload.FilesystemWorkloads(uses, ref)
	ip, share, ok := workload.ParseNFS(ref)
	if !ok {
		res.Skipped = "not an NFS export"
		return res, nil
	}
	match, found := findShare(shares, ip, share)
	if !found {
		res.Skipped = "not a Filestore instance"
		return res, nil
	}
	if !sameVPC(s.WorkerNetwork, match.Network) {
		res.Skipped = "Filestore is on another VPC"
		return res, nil
	}
	if s.OnStart != nil {
		s.OnStart(ref)
	}
	root, cleanup, err := s.Mount(ctx, match.IP+":/"+match.Share)
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	defer cleanup()
	read, err := workload.ReadMounted(root, s.Walk, s.Secrets)
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	res.Secrets = read.Secrets
	res.SecretsRead = read.SecretsRead
	if read.Skipped != "" {
		res.Skipped = read.Skipped
		return res, nil
	}
	res.Packages = read.Packages
	return res, nil
}

func findShare(shares []FilestoreShare, ip, share string) (FilestoreShare, bool) {
	for _, item := range shares {
		if item.IP == ip && strings.EqualFold(item.Share, share) {
			return item, true
		}
	}
	return FilestoreShare{}, false
}

func sameVPC(worker, filestore string) bool {
	name := networkName(worker)
	return name != "" && name == networkName(filestore)
}

func networkName(value string) string {
	value = strings.Trim(strings.TrimSpace(value), "/")
	if value == "" {
		return ""
	}
	if i := strings.LastIndex(value, "/"); i >= 0 {
		value = value[i+1:]
	}
	return value
}

type fileClient struct {
	svc     *file.Service
	project string
}

func (c *fileClient) List(ctx context.Context) ([]FilestoreShare, error) {
	var out []FilestoreShare
	err := c.svc.Projects.Locations.Instances.List("projects/"+c.project+"/locations/-").Pages(ctx, func(resp *file.ListInstancesResponse) error {
		for _, inst := range resp.Instances {
			for _, share := range inst.FileShares {
				if share == nil || share.Name == "" {
					continue
				}
				for _, network := range inst.Networks {
					if network == nil {
						continue
					}
					for _, ip := range network.IpAddresses {
						if ip == "" {
							continue
						}
						out = append(out, FilestoreShare{IP: ip, Share: share.Name, Network: network.Network})
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list filestore instances: %w", err)
	}
	return out, nil
}
