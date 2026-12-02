<!--
Copyright 2026 OpenSourceOM
SPDX-License-Identifier: Apache-2.0
-->

# ADR 011: Container and function package inventory

**Status:** Accepted  
**Date:** 2026-12-02  
**Phase:** 4

## Context

[ADR 006](./006-aws-root-volume-packages.md), [ADR 007](./007-azure-gce-root-volume-packages.md), and [ADR 008](./008-boot-image-packages.md) read a block volume. A container image and a function bundle are also persistent workload storage, and they do not need a snapshot. `om scan k8s` already stores image references on the pod. `om enrich cve` matches `packages` and does not need a new identifier shape. Lambda, Azure Functions, and Cloud Functions are not in the API inventory at all.

## Decision

`om scan workload container`, `om scan workload function aws`, `om scan workload function azure`, and `om scan workload function gcp` are subcommands of the same opt-in scan. `om scan aws`, `om scan azure`, `om scan gcp`, and `om scan k8s` stay read-only. The root-volume and boot-image commands stay as they are.

The container command fetches each image reference already stored on a Kubernetes workload, walks the layers in order, and adds the resulting CPE 2.3 names and package URLs to `packages` on every workload that lists that image. The `images` list stays. Identifiers already stored stay, including a package this image does not contain. Run `om scan k8s` first.

Each function command lists functions in the configured region, reads the deployment package or the function's container image, and writes a workload node for that function. A full run removes function workloads in that account and region that no longer exist. `--function` updates the named functions and leaves the others. A skipped function keeps packages already stored.

No command in this decision attaches a volume or needs to run as root. Layer bytes and bundle bytes are deleted after the walk. The graph, logs, and exports store package identifiers. They do not store file contents, a presigned URL, or function environment variables.

Registry and function credentials stay in the operator environment. A private registry uses an `auths` entry in the docker config. Credential helpers in that file are not run. An ECR registry uses the AWS credential chain. Public images need no credentials.

The walker reads dpkg, apk, and rpm databases, plus Maven jars, Python distributions, and npm `package.json` files. A zstd layer, a foreign layer, and a Cloud Functions repository source are skipped. `WEBSITE_RUN_FROM_PACKAGE` is read only when it is an http or https URL. App settings other than that URL are not stored. Listing Azure app settings uses the `config/appsettings/list` POST.

The new AWS actions are `lambda:ListFunctions` and `lambda:GetFunction`, plus `ecr:GetAuthorizationToken` when the image is in ECR. The new Azure actions are `Microsoft.Web/sites/read` and `Microsoft.Web/sites/config/read`. The new GCP permissions are `cloudfunctions.functions.list` and `storage.objects.get`. The API collectors do not gain these permissions.

Shared filesystems stay on a later Phase 4 issue. ECS services, Cloud Run services, Container Apps, and functions deployed only from a repository stay out. Secret and malware findings stay on Phase 5.

## Consequences

These commands can run from any machine that can reach the registry or the function API. They do not use the scanner-account snapshot role. The Helm chart does not schedule them.

`om enrich cve` is unchanged. It attaches a CVE only when one of these identifiers matches. A function workload is left in place by a later `om scan aws`, `om scan azure`, or `om scan gcp`.

## References

- [docs/ROADMAP.md](../ROADMAP.md)
- [ADR 006](./006-aws-root-volume-packages.md)
- [ADR 008](./008-boot-image-packages.md)
- [Issue #105](https://github.com/OpenSourceOM/core/issues/105)
