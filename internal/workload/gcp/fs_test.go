// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"testing"

	"github.com/OpenSourceOM/core/internal/workload"
)

func TestFilesystemScanSkipsAnotherVPC(t *testing.T) {
	var mounted []string
	scanner := &FilesystemScanner{
		API: fakeFilestore{shares: []FilestoreShare{
			{IP: "10.1.2.3", Share: "vol1", Network: "projects/prod/global/networks/app"},
			{IP: "10.9.9.9", Share: "other", Network: "projects/prod/global/networks/other"},
		}},
		WorkerNetwork: "projects/123/networks/app",
		Mount: func(ctx context.Context, source string) (string, func() error, error) {
			mounted = append(mounted, source)
			return t.TempDir(), func() error { return nil }, nil
		},
		Walk: func(string) ([]string, error) { return []string{"pkg:npm/left-pad@1.2.3"}, nil },
	}
	var got []FilesystemResult
	err := scanner.Scan(context.Background(), []workload.FilesystemUse{{
		WorkloadID: "web",
		Name:       "web",
		Refs:       []string{"nfs:10.1.2.3/vol1", "nfs:10.9.9.9/other", "nfs:10.8.8.8/gone", "efs:fs-aaaaaaaa"},
	}}, func(res FilesystemResult) error {
		got = append(got, res)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mounted) != 1 || mounted[0] != "10.1.2.3:/vol1" {
		t.Fatalf("mounted = %v", mounted)
	}
	if len(got) != 3 {
		t.Fatalf("results = %+v", got)
	}
	if got[0].Skipped != "" || len(got[0].Packages) != 1 || got[0].WorkloadIDs[0] != "web" {
		t.Fatalf("mounted result = %+v", got[0])
	}
	if got[1].Skipped != "not a Filestore instance" {
		t.Fatalf("missing = %+v", got[1])
	}
	if got[2].Skipped != "Filestore is on another VPC" {
		t.Fatalf("other vpc = %+v", got[2])
	}
}

type fakeFilestore struct {
	shares []FilestoreShare
}

func (f fakeFilestore) List(context.Context) ([]FilestoreShare, error) {
	return f.shares, nil
}
