<!--
Copyright 2026 OpenSourceOM
SPDX-License-Identifier: Apache-2.0
-->

# Prowler findings

Prowler stays the scanner. `om import prowler` reads a JSON-OCSF file and rescores FAIL findings that match a resource `om scan aws` already stored.

```bash
om scan aws
prowler aws --status FAIL --output-formats json-ocsf
om import prowler output/*.ocsf.json
```

The shell expands the glob. Pass one or more `.ocsf.json` files.

## What attaches

| Prowler resource | Graph id |
| --- | --- |
| `arn:aws:s3:::NAME` | `aws:{account}:global:datastore:NAME` |
| `arn:aws:ec2:{region}:{account}:instance/i-…` | `aws:{account}:{region}:workload:i-…` |
| `arn:aws:iam::{account}:role/NAME` | `aws:{account}:global:identity:NAME` |
| `arn:aws:iam::{account}:user/NAME` | `aws:{account}:global:identity:user/NAME` |

A role or user ARN with a path uses the last segment as the name, which is the name `om scan aws` stores. S3 object ARNs are skipped. The account on an S3 id comes from `cloud.account.uid`.

PASS and MANUAL results are counted and skipped. A FAIL for any other resource type is counted and skipped. The command does not create a node for a resource the AWS scan did not collect, and it does not delete that inventory. `om scan plugin` is a different command: it replaces inventory for the accounts in its batch.

Azure, GCP, and Kubernetes Prowler findings are counted and skipped.

## Score

The base score comes from the Prowler severity:

| Severity | Base |
| --- | --- |
| Critical | 70 |
| High | 50 |
| Medium | 40 |
| Low | 20 |
| Informational | 5 |

The same graph bonuses as a native rule are then added: 10 when the resource is reachable from the internet, 25 when it sits on a path to a datastore, and 5 when the resource is an admin identity, an admin identity can access it, or a workload assumes an admin identity. The total is capped at 100. A High finding on a path (75, or 85 when it is also internet-reachable) sorts above an isolated Critical (70).

The finding id is `finding:prowler:{check_id}:{graph node id}`. `finding_type` is `prowler`. A `VIOLATES` edge points at the resource. `om rules run` does not turn these rows into attack-path findings. The attack-path rule still uses native findings on the workload.

## Replacement

The files replace Prowler findings for every AWS account they mention. A later import that omits a check deletes that finding. Other finding types in the account stay, and Prowler findings in accounts the file does not mention stay. Import the full report for the account. A file that does not parse writes nothing.

Prowler App can draw AWS attack paths through Cartography. This command is for the queue in Postgres you run, with the score in code.
