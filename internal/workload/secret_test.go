// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OpenSourceOM/core/internal/graph"
)

const (
	samplePEM = "-----BEGIN RSA PRIVATE KEY-----\nbm90LWEtcmVhbC1rZXk=\n-----END RSA PRIVATE KEY-----\n"
	sampleAWS = "AKIA1234567890ABCDEF"
	sampleGCP = `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nZmFrZS1rZXk=\n-----END PRIVATE KEY-----\n"}`
	sampleAz  = "DefaultEndpointsProtocol=https;AccountName=dev;AccountKey=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHijklmno="
)

func TestScanSecretsReportsKindAndPathOnly(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "home", "app", ".ssh", "id_rsa"), samplePEM)
	mustWrite(t, filepath.Join(root, "app", "creds.env"), "aws_access_key_id="+sampleAWS+"\n")
	mustWrite(t, filepath.Join(root, "app", "gcp.json"), sampleGCP)
	mustWrite(t, filepath.Join(root, "app", "azure.txt"), sampleAz)
	mustWrite(t, filepath.Join(root, "docs", "example.env"), "aws_access_key_id=AKIAIOSFODNN7EXAMPLE\n")
	mustWrite(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "Package: openssl\n"+samplePEM)
	outside := filepath.Join(t.TempDir(), "real.pem")
	mustWrite(t, outside, samplePEM)
	if err := os.Symlink(outside, filepath.Join(root, "link.pem")); err != nil {
		t.Fatal(err)
	}

	found, err := ScanSecrets(root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(found)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, leaked := range []string{"bm90LWEtcmVhbC1rZXk", sampleAWS, "ZmFrZS1rZXk", "abcdefghijklmnopqrstuvwxyz0123456789"} {
		if strings.Contains(text, leaked) {
			t.Fatalf("secret value stored: %s", text)
		}
	}
	got := map[string]string{}
	for _, secret := range found {
		got[secret.Path] = secret.Kind
	}
	want := map[string]string{
		"home/app/.ssh/id_rsa": SecretPrivateKey,
		"app/creds.env":        SecretAWSAccessKey,
		"app/gcp.json":         SecretGCPServiceAccount,
		"app/azure.txt":        SecretAzureStorageKey,
	}
	if len(got) != len(want) {
		t.Fatalf("secrets = %#v", found)
	}
	for path, kind := range want {
		if got[path] != kind {
			t.Fatalf("path %s kind = %s, want %s", path, got[path], kind)
		}
	}
}

func TestSecretBatchOmitsValueAndRanks(t *testing.T) {
	workload := graph.Node{
		ID:        "aws:1:us-east-1:workload:i-1",
		Type:      graph.NodeWorkload,
		Name:      "web",
		Provider:  "aws",
		Region:    "us-east-1",
		AccountID: "1",
	}
	batch := SecretBatch(workload, SecretSourceVolume, []Secret{{
		Kind: SecretPrivateKey,
		Path: "home/app/.ssh/id_rsa",
	}})
	raw, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "BEGIN") || strings.Contains(text, sampleAWS) {
		t.Fatalf("finding stored secret material: %s", text)
	}
	props := batch.Nodes[0].Properties
	if props["finding_type"] != graph.FindingTypeSecret || props["secret_kind"] != SecretPrivateKey {
		t.Fatalf("properties = %#v", props)
	}
	if props["path"] != "home/app/.ssh/id_rsa" || props["normalized_score"] != 95 {
		t.Fatalf("properties = %#v", props)
	}
	if batch.Edges[0].Type != graph.EdgeViolates || batch.Edges[0].TargetID != workload.ID {
		t.Fatalf("edge = %#v", batch.Edges[0])
	}
}

func TestReadMountedScansSecretsWhenPackagesAreMissing(t *testing.T) {
	read, err := ReadMounted("/unused", func(string) ([]string, error) {
		return nil, ErrNoPackages
	}, func(string) ([]Secret, error) {
		return []Secret{{Kind: SecretPrivateKey, Path: "id_rsa"}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if read.Skipped != string(ErrNoPackages) || !read.SecretsRead || len(read.Secrets) != 1 {
		t.Fatalf("read = %+v", read)
	}
	skipped, err := ReadMounted("/unused", func(string) ([]string, error) {
		return []string{"pkg:deb/debian/bash@5.2"}, nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if skipped.SecretsRead || skipped.Packages[0] == "" {
		t.Fatalf("read = %+v", skipped)
	}
}
