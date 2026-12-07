<!--
Copyright 2026 OpenSourceOM
SPDX-License-Identifier: Apache-2.0
-->

# opensourceom

Self-hosted [OpenSourceOM](https://opensourceom.org) on Kubernetes: the Core API, optional Postgres, and optional scheduled collectors.

The API image is [`ghcr.io/opensourceom/core`](https://github.com/OpenSourceOM/core/pkgs/container/core). An empty `image.tag` uses the chart `appVersion`.

## Install

```bash
helm repo add opensourceom https://opensourceom.github.io/core
helm repo update
helm install om opensourceom/opensourceom \
  --set postgres.password='change-me'
```

`postgres.password` is required when the chart runs Postgres. The Service is ClusterIP on port 8080:

```bash
kubectl port-forward svc/om-opensourceom 8080:8080
```

Open http://localhost:8080 and create the first admin before that port is reachable from anywhere else.

Chart source: [`deploy/helm/opensourceom`](https://github.com/OpenSourceOM/core/tree/main/deploy/helm/opensourceom). Docs: [Install on Kubernetes](https://opensourceom.org/docs/kubernetes/).

## Scheduled collectors

Collectors stay off until you enable one and supply credentials, an existing Secret, or `serviceAccountAuth`. The CronJob runs `om scan` against the same Postgres the API reads. `om scan demo` is not scheduled.

```bash
helm upgrade om opensourceom/opensourceom \
  --reuse-values \
  --set scan.aws.enabled=true \
  --set scan.aws.existingSecret=aws-creds
```

`aws-creds` must contain `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Azure needs `scan.azure.subscriptionId` and a Secret with `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, and `AZURE_CLIENT_SECRET`. GCP needs `scan.gcp.projectId` and a Secret key named `credentials.json`. With no kubeconfig Secret, `scan.kubernetes.enabled=true` creates a read-only ServiceAccount for this cluster.

Set `postgres.enabled=false` and `postgres.host` to use a database you already run.

## Upgrade

```bash
helm repo update
helm upgrade om opensourceom/opensourceom --reuse-values
```
