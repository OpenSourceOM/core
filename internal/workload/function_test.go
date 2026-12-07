// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package workload

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/OpenSourceOM/core/internal/graph"
)

type fakeFunctions struct {
	items []Function
	err   error
}

func (f fakeFunctions) List(context.Context) ([]Function, error) {
	return f.items, f.err
}

func TestScanFunctionsOmitsPackageURL(t *testing.T) {
	const secret = "https://example.invalid/bundle.zip?sig=secret-token"
	results, err := ScanFunctions(context.Background(), fakeFunctions{items: []Function{{
		Name:       "payments",
		NodeID:     "aws:1:us-east-1:workload:function/payments",
		ResourceID: "arn:aws:lambda:us-east-1:1:function:payments",
		Runtime:    "nodejs20.x",
		URL:        secret,
		Region:     "us-east-1",
		AccountID:  "1",
		Provider:   "aws",
	}}}, FunctionReaders{
		Zip: func(context.Context, string) (Contents, error) {
			return Contents{Packages: []string{"pkg:npm/lodash@4.17.21", "cpe:2.3:a:lodash:lodash:4.17.21:*:*:*:*:*:*:*"}}, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Skipped != "" {
		t.Fatalf("results = %+v", results)
	}
	raw, err := json.Marshal(results[0].Node)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), "bundle.zip") {
		t.Fatalf("node stored the package URL: %s", raw)
	}
	if results[0].Node.Properties[graph.PropWorkloadKind] != graph.WorkloadKindFunction {
		t.Fatalf("properties = %#v", results[0].Node.Properties)
	}
	pkgs, _ := results[0].Node.Properties["packages"].([]string)
	if len(pkgs) != 2 {
		t.Fatalf("packages = %#v", results[0].Node.Properties["packages"])
	}
}

func TestScanFunctionsSkipLeavesPackagesUnset(t *testing.T) {
	results, err := ScanFunctions(context.Background(), fakeFunctions{items: []Function{{
		Name:   "empty",
		NodeID: "aws:1:us-east-1:workload:function/empty",
		URL:    "https://example.invalid/empty.zip",
	}}}, FunctionReaders{
		Zip: func(context.Context, string) (Contents, error) {
			return Contents{}, ErrNoPackages
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Skipped != string(ErrNoPackages) {
		t.Fatalf("skipped = %q", results[0].Skipped)
	}
	if _, ok := results[0].Node.Properties["packages"]; ok {
		t.Fatalf("skip wrote packages: %#v", results[0].Node.Properties)
	}
}

func TestScanFunctionsImageDoesNotDownloadZip(t *testing.T) {
	results, err := ScanFunctions(context.Background(), fakeFunctions{items: []Function{{
		Name:  "img",
		Image: "123.dkr.ecr.us-east-1.amazonaws.com/app:v1",
		URL:   "",
	}}}, FunctionReaders{
		Zip: func(context.Context, string) (Contents, error) {
			t.Fatal("zip reader was called for an image function")
			return Contents{}, nil
		},
		Image: func(context.Context, string) (Contents, error) {
			return Contents{Packages: []string{"pkg:deb/debian/bash@5.2"}}, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if results[0].Node.Properties["image"] != "123.dkr.ecr.us-east-1.amazonaws.com/app:v1" {
		t.Fatalf("properties = %#v", results[0].Node.Properties)
	}
}

func TestScanFunctionsSecretOmitsValue(t *testing.T) {
	results, err := ScanFunctions(context.Background(), fakeFunctions{items: []Function{{
		Name:   "keyed",
		NodeID: "aws:1:us-east-1:workload:function/keyed",
		URL:    "https://example.invalid/keyed.zip",
	}}}, FunctionReaders{
		Zip: func(context.Context, string) (Contents, error) {
			return Contents{Secrets: []Secret{{Kind: SecretPrivateKey, Path: "id_rsa"}}}, nil
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !results[0].SecretsRead || results[0].Skipped != string(ErrNoPackages) {
		t.Fatalf("result = %+v", results[0])
	}
	raw, err := json.Marshal(results[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "BEGIN") || strings.Contains(string(raw), sampleAWS) {
		t.Fatalf("result stored secret material: %s", raw)
	}
	if _, ok := results[0].Node.Properties["packages"]; ok {
		t.Fatalf("secret-only read wrote packages: %#v", results[0].Node.Properties)
	}
}

func TestScanFunctionsMissingName(t *testing.T) {
	_, err := ScanFunctions(context.Background(), fakeFunctions{items: []Function{{Name: "other"}}}, FunctionReaders{}, []string{"payments"})
	if err == nil || !strings.Contains(err.Error(), "payments") {
		t.Fatalf("err = %v", err)
	}
}
