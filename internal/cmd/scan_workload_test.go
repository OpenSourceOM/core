// Copyright 2026 OpenSourceOM
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"strings"
	"testing"

	awsv "github.com/OpenSourceOM/core/internal/workload/aws"
	azurev "github.com/OpenSourceOM/core/internal/workload/azure"
	gcpv "github.com/OpenSourceOM/core/internal/workload/gcp"
	"github.com/spf13/cobra"
)

func TestScanWorkloadRegistered(t *testing.T) {
	var workloadCmd *cobra.Command
	for _, command := range scanCmd.Commands() {
		if command.Name() == "workload" {
			workloadCmd = command
			break
		}
	}
	if workloadCmd == nil {
		t.Fatal("om scan workload is not registered")
	}
	if workloadCmd.Runnable() {
		t.Fatal("om scan workload runs a scan; name the cloud")
	}
	aws := commandByName(t, workloadCmd, "aws")
	for _, action := range append(append([]string{}, awsv.Permissions...), awsv.WorkerPermissions...) {
		if !strings.Contains(aws.Long, action) {
			t.Errorf("aws help missing %s", action)
		}
	}
	azure := commandByName(t, workloadCmd, "azure")
	for _, action := range append(append([]string{}, azurev.Permissions...), azurev.WorkerPermissions...) {
		if !strings.Contains(azure.Long, action) {
			t.Errorf("azure help missing %s", action)
		}
	}
	gcp := commandByName(t, workloadCmd, "gcp")
	for _, action := range append(append([]string{}, gcpv.Permissions...), gcpv.WorkerPermissions...) {
		if !strings.Contains(gcp.Long, action) {
			t.Errorf("gcp help missing %s", action)
		}
	}
	image := commandByName(t, workloadCmd, "image")
	if image.Runnable() {
		t.Fatal("om scan workload image runs a scan; name the cloud")
	}
	awsImage := commandByName(t, image, "aws")
	for _, action := range append(append([]string{}, awsv.ImagePermissions...), awsv.WorkerPermissions...) {
		if !strings.Contains(awsImage.Long, action) {
			t.Errorf("image aws help missing %s", action)
		}
	}
	azureImage := commandByName(t, image, "azure")
	for _, action := range append(append([]string{}, azurev.ImagePermissions...), azurev.WorkerPermissions...) {
		if !strings.Contains(azureImage.Long, action) {
			t.Errorf("image azure help missing %s", action)
		}
	}
	gcpImage := commandByName(t, image, "gcp")
	for _, action := range append(append([]string{}, gcpv.ImagePermissions...), gcpv.WorkerPermissions...) {
		if !strings.Contains(gcpImage.Long, action) {
			t.Errorf("image gcp help missing %s", action)
		}
	}
	commandByName(t, workloadCmd, "container")
	function := commandByName(t, workloadCmd, "function")
	if function.Runnable() {
		t.Fatal("om scan workload function runs a scan; name the cloud")
	}
	awsFunction := commandByName(t, function, "aws")
	for _, action := range awsv.FunctionPermissions {
		if !strings.Contains(awsFunction.Long, action) {
			t.Errorf("function aws help missing %s", action)
		}
	}
	azureFunction := commandByName(t, function, "azure")
	for _, action := range azurev.FunctionPermissions {
		if !strings.Contains(azureFunction.Long, action) {
			t.Errorf("function azure help missing %s", action)
		}
	}
	gcpFunction := commandByName(t, function, "gcp")
	for _, action := range gcpv.FunctionPermissions {
		if !strings.Contains(gcpFunction.Long, action) {
			t.Errorf("function gcp help missing %s", action)
		}
	}
	fs := commandByName(t, workloadCmd, "fs")
	if fs.Runnable() {
		t.Fatal("om scan workload fs runs a scan; name the cloud")
	}
	awsFS := commandByName(t, fs, "aws")
	for _, action := range awsv.FilesystemPermissions {
		if !strings.Contains(awsFS.Long, action) {
			t.Errorf("fs aws help missing %s", action)
		}
	}
	azureFS := commandByName(t, fs, "azure")
	for _, action := range azurev.FilesystemPermissions {
		if !strings.Contains(azureFS.Long, action) {
			t.Errorf("fs azure help missing %s", action)
		}
	}
	gcpFS := commandByName(t, fs, "gcp")
	for _, action := range gcpv.FilesystemPermissions {
		if !strings.Contains(gcpFS.Long, action) {
			t.Errorf("fs gcp help missing %s", action)
		}
	}
}

func commandByName(t *testing.T, parent *cobra.Command, name string) *cobra.Command {
	t.Helper()
	for _, command := range parent.Commands() {
		if command.Name() == name {
			return command
		}
	}
	t.Fatalf("%s is not registered", name)
	return nil
}
