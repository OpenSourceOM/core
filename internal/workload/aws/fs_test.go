// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/OpenSourceOM/core/internal/workload"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/efs"
	efstypes "github.com/aws/aws-sdk-go-v2/service/efs/types"
	"github.com/aws/smithy-go"
)

func TestFilesystemScanMountsOnceInTheWorkerVPC(t *testing.T) {
	var mounted []string
	scanner := &FilesystemScanner{
		EFS:    &fakeEFS{systems: map[string]string{"fs-aaaaaaaa": "vpc-prod"}, missing: map[string]bool{"fs-bbbbbbbb": true}},
		EC2:    &fakeVPC{vpc: "vpc-prod"},
		Region: "us-east-1",
		Worker: Worker{InstanceID: "i-worker"},
		Mount: func(ctx context.Context, source string) (string, func() error, error) {
			mounted = append(mounted, source)
			return t.TempDir(), func() error { return nil }, nil
		},
		Walk: func(string) ([]string, error) {
			return []string{"pkg:npm/left-pad@1.2.3"}, nil
		},
	}
	uses := []workload.FilesystemUse{
		{WorkloadID: "web", Name: "web", Refs: []string{"efs:fs-aaaaaaaa", "nfs:10.0.0.5/vol1"}},
		{WorkloadID: "api", Name: "api", Refs: []string{"efs:fs-aaaaaaaa"}},
		{WorkloadID: "old", Name: "old", Refs: []string{"efs:fs-bbbbbbbb"}},
		{WorkloadID: "other", Name: "other", Refs: []string{"efs:fs-cccccccc"}},
	}
	fake := scanner.EFS.(*fakeEFS)
	fake.systems["fs-cccccccc"] = "vpc-other"

	var got []FilesystemResult
	if err := scanner.Scan(context.Background(), uses, func(res FilesystemResult) error {
		got = append(got, res)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(mounted) != 1 || mounted[0] != "fs-aaaaaaaa.efs.us-east-1.amazonaws.com:/" {
		t.Fatalf("mounted = %v", mounted)
	}
	if len(got) != 3 {
		t.Fatalf("results = %+v", got)
	}
	if got[0].Skipped != "" || strings.Join(got[0].WorkloadIDs, ",") != "web,api" || len(got[0].Packages) != 1 {
		t.Fatalf("mounted result = %+v", got[0])
	}
	if got[1].Ref != "efs:fs-bbbbbbbb" || got[1].Skipped != "not in this account" {
		t.Fatalf("missing = %+v", got[1])
	}
	if got[2].Ref != "efs:fs-cccccccc" || got[2].Skipped != "no mount target in this VPC" {
		t.Fatalf("other vpc = %+v", got[2])
	}
}

func TestFilesystemScanUnmountsWhenTheWalkFails(t *testing.T) {
	unmounted := false
	scanner := &FilesystemScanner{
		EFS:    &fakeEFS{systems: map[string]string{"fs-aaaaaaaa": "vpc-prod"}},
		EC2:    &fakeVPC{vpc: "vpc-prod"},
		Region: "us-east-1",
		Worker: Worker{InstanceID: "i-worker"},
		Mount: func(ctx context.Context, source string) (string, func() error, error) {
			return t.TempDir(), func() error { unmounted = true; return nil }, nil
		},
		Walk: func(string) ([]string, error) { return nil, errors.New("read failed") },
	}
	err := scanner.Scan(context.Background(), []workload.FilesystemUse{{
		WorkloadID: "web", Refs: []string{"efs:fs-aaaaaaaa"},
	}}, nil)
	if err == nil || !unmounted {
		t.Fatalf("err = %v, unmounted = %v", err, unmounted)
	}
}

type fakeEFS struct {
	systems map[string]string
	missing map[string]bool
}

func (f *fakeEFS) DescribeFileSystems(ctx context.Context, in *efs.DescribeFileSystemsInput, _ ...func(*efs.Options)) (*efs.DescribeFileSystemsOutput, error) {
	id := aws.ToString(in.FileSystemId)
	if f.missing[id] {
		return nil, &smithy.GenericAPIError{Code: "FileSystemNotFound", Message: "missing"}
	}
	if _, ok := f.systems[id]; !ok {
		return nil, &smithy.GenericAPIError{Code: "FileSystemNotFound", Message: "missing"}
	}
	return &efs.DescribeFileSystemsOutput{FileSystems: []efstypes.FileSystemDescription{{FileSystemId: aws.String(id)}}}, nil
}

func (f *fakeEFS) DescribeMountTargets(ctx context.Context, in *efs.DescribeMountTargetsInput, _ ...func(*efs.Options)) (*efs.DescribeMountTargetsOutput, error) {
	id := aws.ToString(in.FileSystemId)
	return &efs.DescribeMountTargetsOutput{MountTargets: []efstypes.MountTargetDescription{{
		FileSystemId:   aws.String(id),
		VpcId:          aws.String(f.systems[id]),
		LifeCycleState: efstypes.LifeCycleStateAvailable,
	}}}, nil
}

type fakeVPC struct {
	vpc string
}

func (f *fakeVPC) DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: []ec2types.Instance{{
		InstanceId: aws.String(in.InstanceIds[0]),
		VpcId:      aws.String(f.vpc),
	}}}}}, nil
}
