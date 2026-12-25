# Custom Rules (`rules/`)

This directory contains curated, **opt-in custom rule packs** written as sandboxed `type: expr` entries under the top-level `rules:` key. They run in the detect stage after `anydiff`'s 26 built-in detectors, and live **outside** them so you can enable, customize, or copy only the governance policies that fit your team.

## Available Rule Packs

| File | Adapter | Included Custom Anomaly Codes |
| :--- | :---: | :--- |
| [`terraform.yaml`](https://github.com/ardikabs/anydiff/blob/main/rules/terraform.yaml) | `anydiff tf` | `TF_UNPINNED_GIT_MODULE`, `TF_UNPINNED_REGISTRY_MODULE`, `TF_HIGH_RISK_FRESH_MODULE_REVIEW`, `TF_IMPORT_WITH_REPLACEMENT`, `TF_ORPHANED_HIGH_RISK_RESOURCE`, `TF_NETWORK_DESTROY_BEFORE_CREATE`, `TF_FORCED_RESOURCE_REPLACEMENT`, `TF_PUBLIC_SG_INGRESS`, `TF_WILDCARD_IAM_POLICY_CHANGE`, `TF_PUBLIC_STATEFUL_EXPOSURE`, `TF_STATEFUL_ENCRYPTION_MODIFIED`, `TF_SENSITIVE_SECRET_ROTATED`, `TF_BULK_DELETION_GUARD`, `TF_BULK_REPLACEMENT_GUARD` |
| [`kubernetes.yaml`](https://github.com/ardikabs/anydiff/blob/main/rules/kubernetes.yaml) | `anydiff k8s` | `K8S_SINGLE_REPLICA_PROD`, `K8S_SECRET_ROTATED_ALERT`, `K8S_CRD_MUTATED`, `K8S_CLUSTER_WIDE_RBAC_CREATED`, `K8S_LARGE_MANIFEST_BLAST_RADIUS` |
| [`repo.yaml`](https://github.com/ardikabs/anydiff/blob/main/rules/repo.yaml) | `anydiff repo` | `REPO_BINARY_FILE_ADDED`, `REPO_ANYDIFF_CONFIG_MODIFIED`, `REPO_MIGRATION_DELETED`, `REPO_LARGE_DIFF_BLAST_RADIUS`, `REPO_MULTI_MAJOR_BUMPS` |

## Usage

Pass a pack directly with `--config` / `-c` (no `--enable-hooks` required because `type: expr` rules are sandboxed):

```bash
# Terraform / OpenTofu
terraform show -json tfplan | anydiff tf -c rules/terraform.yaml -f markdown --fail-on HIGH

# Kubernetes manifests (diff mode)
anydiff k8s --base old.yaml -i new.yaml -c rules/kubernetes.yaml -f markdown --fail-on HIGH

# Repository git diff
git diff origin/main...HEAD | anydiff repo -c rules/repo.yaml -f markdown --fail-on HIGH
```

Or copy individual entries into the `rules:` list of your repository's `.anydiff.yaml` (a single `.anydiff.yaml` can combine `adapter: tf`, `adapter: k8s`, and `adapter: repo` rules together). Rule names must be unique within one config.

## Naming Your Codes

Use the adapter prefix in your own rule codes: `TF_` for `adapter: tf`, `K8S_` for `adapter: k8s`, and `REPO_` for `adapter: repo`. The anomaly code is also the SARIF rule `id` (`anydiff -f sarif`), so a prefix keeps IDs unique across adapters. All three packs here follow this convention, and the built-in codes always do. It is a recommendation only; `anydiff` does not enforce it. See [Naming Custom Rule Codes](anomaly-codes.md#7-naming-custom-rule-codes).

See [anomaly-codes.md](anomaly-codes.md) for built-in and custom anomaly codes, [user-guide.md](index.md#5-writing-rules-rules) for writing your own rules, [references.md](../reference/index.md) for all `.anydiff.yaml` and `rules:` fields, and [hook-data-reference.md](../reference/hook-data-reference.md) for the exact `data.digest` and `data.anomalies` fields available in `when:` expressions for each adapter.
