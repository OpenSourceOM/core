// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/OpenSourceOM/core/internal/workload"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	efstypes "github.com/aws/aws-sdk-go-v2/service/efs/types"
	"github.com/aws/smithy-go"
)

// FilesystemPermissions are the IAM actions for reading EFS that a workload
// already mounts. CreateMountTarget is not one of them.
var FilesystemPermissions = []string{
	"ec2:DescribeInstances",
	"elasticfilesystem:DescribeFileSystems",
	"elasticfilesystem:DescribeMountTargets",
}

// FilesystemResult is one EFS filesystem after it has been unmounted.
type FilesystemResult struct {
	Ref         string
	Packages    []string
	Secrets     []workload.Secret
	SecretsRead bool
	WorkloadIDs []string
	Names       []string
	Skipped     string
}

type efsAPI interface {
	DescribeFileSystems(context.Context, *efs.DescribeFileSystemsInput, ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error)
	DescribeMountTargets(context.Context, *efs.DescribeMountTargetsInput, ...func(*efs.Options)) (*efs.DescribeMountTargetsOutput, error)
}

type instanceVPC interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

// FilesystemScanner mounts EFS filesystems already recorded on workloads.
// It does not create a mount target or a security group rule.
type FilesystemScanner struct {
	EFS     efsAPI
	EC2     instanceVPC
	Region  string
	Worker  Worker
	Timeout time.Duration
	Mount   func(ctx context.Context, source string) (root string, cleanup func() error, err error)
	Walk    func(root string) ([]string, error)
	Secrets func(root string) ([]workload.Secret, error)
	OnStart func(ref string)
}

// NewFilesystemScanner uses the default AWS credential chain in the account
// being scanned.
func NewFilesystemScanner(ctx context.Context, region string, worker Worker) (*FilesystemScanner, error) {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}
	return &FilesystemScanner{
		EFS:    efs.NewFromConfig(cfg),
		EC2:    ec2.NewFromConfig(cfg),
		Region: region,
		Worker: worker,
	}, nil
}

// Scan reads each EFS reference once and calls write after it is unmounted.
func (s *FilesystemScanner) Scan(ctx context.Context, uses []workload.FilesystemUse, write func(FilesystemResult) error) error {
	if s.EFS == nil || s.EC2 == nil || s.Mount == nil || s.Walk == nil {
		return fmt.Errorf("filesystem scan is missing an EFS client, mount, or package walker")
	}
	if s.Worker.InstanceID == "" || s.Region == "" {
		return fmt.Errorf("worker instance id and region are required")
	}
	vpc, err := s.workerVPC(ctx)
	if err != nil {
		return err
	}
	timeout := s.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	var failed []error
	for _, ref := range workload.FilesystemRefs(uses, workload.KindEFS) {
		ictx, cancel := context.WithTimeout(ctx, timeout)
		res, scanErr := s.scanOne(ictx, ref, vpc, uses)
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

func (s *FilesystemScanner) scanOne(ctx context.Context, ref, vpc string, uses []workload.FilesystemUse) (FilesystemResult, error) {
	res := FilesystemResult{Ref: ref}
	res.WorkloadIDs, res.Names = workload.FilesystemWorkloads(uses, ref)
	id, ok := workload.ParseEFS(ref)
	if !ok {
		res.Skipped = "not an EFS filesystem"
		return res, nil
	}
	_, err := s.EFS.DescribeFileSystems(ctx, &efs.DescribeFileSystemsInput{FileSystemId: aws.String(id)})
	if err != nil {
		if notFound(err) {
			res.Skipped = "not in this account"
			return res, nil
		}
		return FilesystemResult{}, fmt.Errorf("%s: describe file system: %w", ref, err)
	}
	inVPC, err := s.mountTargetInVPC(ctx, id, vpc)
	if err != nil {
		return FilesystemResult{}, fmt.Errorf("%s: %w", ref, err)
	}
	if !inVPC {
		res.Skipped = "no mount target in this VPC"
		return res, nil
	}
	if s.OnStart != nil {
		s.OnStart(ref)
	}
	root, cleanup, err := s.Mount(ctx, efsDNS(id, s.Region))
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

func (s *FilesystemScanner) workerVPC(ctx context.Context) (string, error) {
	out, err := s.EC2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{s.Worker.InstanceID}})
	if err != nil {
		return "", fmt.Errorf("describe worker: %w", err)
	}
	for _, reservation := range out.Reservations {
		for _, inst := range reservation.Instances {
			if aws.ToString(inst.InstanceId) == s.Worker.InstanceID && aws.ToString(inst.VpcId) != "" {
				return aws.ToString(inst.VpcId), nil
			}
		}
	}
	return "", fmt.Errorf("worker %s has no VPC", s.Worker.InstanceID)
}

func (s *FilesystemScanner) mountTargetInVPC(ctx context.Context, id, vpc string) (bool, error) {
	input := &efs.DescribeMountTargetsInput{FileSystemId: aws.String(id)}
	for {
		page, err := s.EFS.DescribeMountTargets(ctx, input)
		if err != nil {
			return false, fmt.Errorf("describe mount targets: %w", err)
		}
		for _, target := range page.MountTargets {
			if target.LifeCycleState == efstypes.LifeCycleStateAvailable && aws.ToString(target.VpcId) == vpc {
				return true, nil
			}
		}
		if page.NextMarker == nil || aws.ToString(page.NextMarker) == "" {
			return false, nil
		}
		input.Marker = page.NextMarker
	}
}

func efsDNS(id, region string) string {
	suffix := "amazonaws.com"
	if len(region) >= 3 && region[:3] == "cn-" {
		suffix = "amazonaws.com.cn"
	}
	return id + ".efs." + region + "." + suffix + ":/"
}

func notFound(err error) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == "FileSystemNotFound"
}
