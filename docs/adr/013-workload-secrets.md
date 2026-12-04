<!--
Copyright 2026 OpenSourceOM
SPDX-License-Identifier: Apache-2.0
-->

# ADR 013: Secret findings on inventoried workload storage

**Status:** Accepted  
**Date:** 2026-12-04  
**Phase:** 5

## Context

[Phase 4](../ROADMAP.md) opens a root volume, a boot image, a container layer, a function bundle, or a shared filesystem and stores package identifiers. A private key or cloud credential on that same storage is invisible. [Issue #107](https://github.com/OpenSourceOM/core/issues/107) says a recognized secret pattern there becomes a finding. The graph stores the kind and the path. It does not store the secret. Object bodies and database rows stay out. Malware signatures are [#108](https://github.com/OpenSourceOM/core/issues/108).

## Decision

The existing `om scan workload` commands scan for secrets while the storage is already open. There is no separate command and no new cloud API. A skip that happens before the bytes are read, including Windows, LVM, a zstd layer, and a foreign layer, does not change secret findings already stored.

The patterns are a PEM private key, an AWS access key id (`AKIA` or `ASIA`, except the documented examples `AKIAIOSFODNN7EXAMPLE` and `ASIAIOSFODNN7EXAMPLE`), a GCP service account JSON key, and an Azure storage `AccountKey`. A service account file is one finding, not a second private-key finding for the PEM inside it. Package databases and `os-release` are not scanned. Other regular files are read up to 1 MiB. Symlinks are not followed. A directory on another filesystem is not entered. The file bytes are discarded.

Each match is a `Finding` with `finding_type` `secret`, `secret_kind`, `path`, and `secret_source`. `secret_source` is `volume`, `image`, `function`, `container:<image>`, or `filesystem:<ref>`. The finding has a `VIOLATES` edge to the workload and a normalized score, so `om rules run` ranks it the same way it ranks any other finding on an internet-reachable workload that can reach a datastore. A later read of the same source replaces the findings for that workload and source, including with none. A read that did not run leaves them in place.

Logs and exports print the kind and the path. They do not print the matched bytes.

## Consequences

A root-volume scan replaces `volume` findings and does not remove findings from an image, a container, or a filesystem. Run those commands again after the storage changes. A container image that a workload stops listing leaves that image's findings until the workload is removed.

The scan reads more file bodies than the package walk. It still does not store them, and it does not open storage Phase 4 does not open.

## References

- [docs/ROADMAP.md](../ROADMAP.md)
- [ADR 011](./011-container-function-packages.md)
- [ADR 012](./012-shared-filesystem-packages.md)
- [Issue #107](https://github.com/OpenSourceOM/core/issues/107)
