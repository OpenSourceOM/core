// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"strings"
	"testing"

	"github.com/OpenSourceOM/core/internal/workload"
)

func TestFilesystemScanMountsNFSAndSkipsSMBWithoutCredentials(t *testing.T) {
	var mounted []string
	scanner := &FilesystemScanner{
		API: fakeShares{"logs.file.core.windows.net/app": "SMB", "store.file.core.windows.net/data": "NFS"},
		MountNFS: func(ctx context.Context, source string) (string, func() error, error) {
			mounted = append(mounted, source)
			return t.TempDir(), func() error { return nil }, nil
		},
		MountCIFS: func(ctx context.Context, source, credentials string) (string, func() error, error) {
			t.Fatal("mounted SMB without credentials")
			return "", nil, nil
		},
		Walk: func(string) ([]string, error) { return []string{"pkg:npm/left-pad@1.2.3"}, nil },
	}
	var got []FilesystemResult
	err := scanner.Scan(context.Background(), []workload.FilesystemUse{
		{WorkloadID: "web", Name: "web", Refs: []string{"azurefiles:logs.file.core.windows.net/app", "azurefiles:store.file.core.windows.net/data"}},
		{WorkloadID: "old", Refs: []string{"azurefiles:missing.file.core.windows.net/share"}},
	}, func(res FilesystemResult) error {
		got = append(got, res)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(mounted) != 1 || mounted[0] != "store.file.core.windows.net:/store/data" {
		t.Fatalf("mounted = %v", mounted)
	}
	if len(got) != 3 {
		t.Fatalf("results = %+v", got)
	}
	if got[0].Skipped != "SMB share needs --cifs-credentials" {
		t.Fatalf("smb = %+v", got[0])
	}
	if got[1].Skipped != "not in this subscription" {
		t.Fatalf("missing = %+v", got[1])
	}
	if got[2].Skipped != "" || strings.Join(got[2].WorkloadIDs, ",") != "web" {
		t.Fatalf("nfs = %+v", got[2])
	}
}

func TestFilesystemScanMountsSMBWithACredentialsFile(t *testing.T) {
	var creds string
	scanner := &FilesystemScanner{
		API:         fakeShares{"logs.file.core.windows.net/app": "SMB"},
		Credentials: "/etc/smbcredentials",
		MountNFS: func(context.Context, string) (string, func() error, error) {
			t.Fatal("mounted SMB as NFS")
			return "", nil, nil
		},
		MountCIFS: func(ctx context.Context, source, credentials string) (string, func() error, error) {
			creds = source + " " + credentials
			return t.TempDir(), func() error { return nil }, nil
		},
		Walk: func(string) ([]string, error) { return []string{"pkg:npm/left-pad@1.2.3"}, nil },
	}
	if err := scanner.Scan(context.Background(), []workload.FilesystemUse{{
		WorkloadID: "web", Refs: []string{"azurefiles:logs.file.core.windows.net/app"},
	}}, func(res FilesystemResult) error {
		if res.Skipped != "" || len(res.Packages) != 1 {
			t.Fatalf("result = %+v", res)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if creds != "//logs.file.core.windows.net/app /etc/smbcredentials" {
		t.Fatalf("cifs = %s", creds)
	}
}

type fakeShares map[string]string

func (f fakeShares) Protocol(ctx context.Context, host, share string) (string, bool, error) {
	protocol, ok := f[host+"/"+share]
	return protocol, ok, nil
}
