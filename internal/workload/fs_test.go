// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedFilesystemsReadsFstabAndSystemd(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "etc", "fstab"), `
UUID=abc / ext4 defaults 0 0
fs-0123456789abcdef0.efs.us-east-1.amazonaws.com:/ /mnt/efs nfs4 nfsvers=4.1 0 0
fs-aaaaaaaa:/ /mnt/efs2 efs _netdev 0 0
//Logs.file.core.windows.net/App /mnt/azure cifs vers=3.0 0 0
store.file.core.windows.net:/store/data /mnt/nfs nfs vers=4,minorversion=1 0 0
10.1.2.3:/vol1/app /mnt/filestore nfs defaults 0 0
10.1.2.3:/vol1 /mnt/again nfs defaults 0 0
8.8.8.8:/public /mnt/no nfs defaults 0 0
/dev/nvme1n1 /data xfs defaults 0 0
/mnt/efs /srv none bind 0 0
`)
	mustWrite(t, filepath.Join(root, "etc", "systemd", "system", "data.mount"), `
[Mount]
What=fs-bbbbbbbb.efs.eu-west-1.amazonaws.com:/
Where=/srv/data
Type=nfs4
Options=ro
`)
	mustWrite(t, filepath.Join(root, "usr", "lib", "systemd", "system", "bind.mount"), `
[Mount]
What=/mnt/efs
Where=/srv
Type=none
Options=bind
`)

	got := SharedFilesystems(root)
	want := []string{
		"azurefiles:logs.file.core.windows.net/app",
		"azurefiles:store.file.core.windows.net/data",
		"efs:fs-0123456789abcdef0",
		"efs:fs-aaaaaaaa",
		"efs:fs-bbbbbbbb",
		"nfs:10.1.2.3/vol1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("filesystems = %v", got)
	}
}

func TestWalkFSReadsPackageMetadataOnly(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "var", "lib", "dpkg", "status"), `
Package: openssl
Status: install ok installed
Architecture: amd64
Version: 1.1.1n-0ubuntu1

`)
	mustWrite(t, filepath.Join(root, "etc", "os-release"), "ID=ubuntu\nVERSION_ID=20.04\n")
	mustWrite(t, filepath.Join(root, "app", "node_modules", "left-pad", "package.json"), `{"name":"left-pad","version":"1.2.3"}`)
	mustWrite(t, filepath.Join(root, "notes.txt"), "customer record pkg:deb/ubuntu/secret@1.0\n")

	got, err := WalkFS(root)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "pkg:npm/left-pad@1.2.3") {
		t.Fatalf("missing npm package: %s", joined)
	}
	if !strings.Contains(joined, "pkg:deb/ubuntu/openssl@1.1.1n-0ubuntu1") {
		t.Fatalf("missing dpkg package: %s", joined)
	}
	if strings.Contains(joined, "secret") {
		t.Fatalf("customer file was inventoried: %s", joined)
	}
}

func TestWalkFSEmpty(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "notes.txt"), "no packages here\n")
	if _, err := WalkFS(root); err != ErrNoPackages {
		t.Fatalf("err = %v", err)
	}
}

func TestCIFSOptionsRejectsARelativePath(t *testing.T) {
	if _, err := cifsOptions("creds"); err == nil {
		t.Fatal("accepted a relative credentials path")
	}
	opts, err := cifsOptions("/etc/smbcredentials")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(opts, "credentials=/etc/smbcredentials") || !strings.Contains(opts, "ro") {
		t.Fatalf("options = %s", opts)
	}
}

func TestFilesystemWorkloadsGroupsASharedRef(t *testing.T) {
	uses := []FilesystemUse{
		{WorkloadID: "web", Name: "web", Refs: []string{"efs:fs-aaaaaaaa", "nfs:10.0.0.5/vol1"}},
		{WorkloadID: "api", Name: "api", Refs: []string{"efs:fs-aaaaaaaa"}},
	}
	refs := FilesystemRefs(uses, KindEFS)
	if len(refs) != 1 || refs[0] != "efs:fs-aaaaaaaa" {
		t.Fatalf("refs = %v", refs)
	}
	ids, names := FilesystemWorkloads(uses, "efs:fs-aaaaaaaa")
	if strings.Join(ids, ",") != "web,api" || strings.Join(names, ",") != "web,api" {
		t.Fatalf("workloads = %v %v", ids, names)
	}
}

func mustWrite(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
