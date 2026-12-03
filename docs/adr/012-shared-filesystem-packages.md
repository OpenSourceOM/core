<!--
Copyright 2026 OpenSourceOM
SPDX-License-Identifier: Apache-2.0
-->

# ADR 012: Shared filesystem package inventory

**Status:** Accepted  
**Date:** 2026-12-02  
**Phase:** 4

## Context

[ADR 006](./006-aws-root-volume-packages.md) reads a block volume. An application can be installed on a filesystem mounted into the VM instead: EFS, Azure Files, or Filestore. The root-volume scan then reports the packages on the disk and misses the library on the mount.

Those filesystems are not block volumes. A snapshot cannot be shared into the scanner account without a new network path. [Issue #106](https://github.com/OpenSourceOM/core/issues/106) says the scan uses the account's existing mount permissions and does not open the filesystem to a new network.

## Decision

`om scan workload fs aws`, `om scan workload fs azure`, and `om scan workload fs gcp` are subcommands of the same opt-in scan. `om scan aws`, `om scan azure`, and `om scan gcp` stay read-only.

The root-volume scan and the boot-image scan, while the guest is mounted, read `/etc/fstab` and systemd `.mount` units. They store EFS ids, Azure Files hosts and shares, and private NFS exports on the workload as `filesystems`. File contents are not stored. The root-volume scan replaces that list, including with an empty list when the guest no longer mounts one. The boot-image scan adds mounts found on the image and does not remove mounts already stored. An API scan that omits `filesystems` keeps the list.

The filesystem command runs as root on a worker in the account, subscription, or project being scanned, on a network that can already reach the filesystem. It mounts each recorded filesystem once, read-only, and adds the CPE 2.3 names and package URLs to every workload that lists it. Packages already stored stay. The walk reads dpkg, apk, and rpm databases at the mount root, plus Maven jars, Python distributions, and npm `package.json` files. Other file bodies are not read.

An EFS filesystem is mounted only when `DescribeMountTargets` shows an available mount target in the worker's VPC. The command does not call `CreateMountTarget`. An Azure Files share is mounted only when the share exists in the subscription. NFS is mounted without a credential. SMB needs `--cifs-credentials`, a file `mount` reads; the path is not stored. The command does not create a private endpoint. A Filestore export is mounted only when the instance's VPC name is the worker's VPC name. The command does not add a network.

A filesystem the account no longer has is skipped. The mount is removed when the walk finishes, including when it fails. The graph, logs, and exports store package identifiers. They do not store file contents.

The new AWS actions are `elasticfilesystem:DescribeFileSystems`, `elasticfilesystem:DescribeMountTargets`, and `ec2:DescribeInstances`. The new Azure actions are `Microsoft.Storage/storageAccounts/read` and `Microsoft.Storage/storageAccounts/fileServices/shares/read`. The new GCP permission is `file.instances.list`. The API collectors do not gain these permissions.

Object bodies and database rows stay out. LVM roots and data disks stay out. A filesystem that requires the EFS mount helper is not given a new credential.

## Consequences

The filesystem command cannot run in the scanner account. The worker has to be on the network that already mounts the filesystem. The Helm chart does not schedule it.

A later root-volume scan replaces `packages` with what is on the disk. Run the filesystem command again after that. `om enrich cve` is unchanged. It attaches a CVE only when one of these identifiers matches.

## References

- [docs/ROADMAP.md](../ROADMAP.md)
- [ADR 006](./006-aws-root-volume-packages.md)
- [ADR 009](./009-scanner-account.md)
- [Issue #106](https://github.com/OpenSourceOM/core/issues/106)
