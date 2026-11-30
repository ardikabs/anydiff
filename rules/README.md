# Custom Rules (`rules/`)

This directory contains curated, **opt-in custom rule packs** written as sandboxed `type: expr` entries under the top-level `rules:` key. They run in the detect stage after `anydiff`'s 26 built-in detectors, and live **outside** them so you can enable, customize, or copy only the governance policies that fit your team.

## Available Rule Packs

| File | Adapter | Included Custom Anomaly Codes |
| :--- | :---: | :--- |
| [`terraform.yaml`](terraform.yaml) | `anydiff tf` | `UNPINNED_GIT_MODULE`, `UNPINNED_REGISTRY_MODULE`, `HIGH_RISK_FRESH_MODULE_REVIEW`, `IMPORT_WITH_REPLACEMENT`, `ORPHANED_HIGH_RISK_RESOURCE`, `NETWORK_DESTROY_BEFORE_CREATE`, `FORCED_RESOURCE_REPLACEMENT`, `PUBLIC_SG_INGRESS`, `WILDCARD_IAM_POLICY_CHANGE`, `PUBLIC_STATEFUL_EXPOSURE`, `STATEFUL_ENCRYPTION_MODIFIED`, `SENSITIVE_SECRET_ROTATED`, `BULK_DELETION_GUARD`, `BULK_REPLACEMENT_GUARD` |
| [`kubernetes.yaml`](kubernetes.yaml) | `anydiff k8s` | `K8S_SINGLE_REPLICA_PROD`, `K8S_SECRET_ROTATED_ALERT`, `K8S_CRD_MUTATED`, `K8S_CLUSTER_WIDE_RBAC_CREATED`, `K8S_LARGE_MANIFEST_BLAST_RADIUS` |
| [`repo.yaml`](repo.yaml) | `anydiff repo` | `REPO_BINARY_FILE_ADDED`, `REPO_ANYDIFF_CONFIG_MODIFIED`, `REPO_MIGRATION_DELETED`, `REPO_LARGE_DIFF_BLAST_RADIUS`, `REPO_MULTI_MAJOR_BUMPS` |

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

See [docs/anydiff/anomaly-codes.md](../docs/anydiff/anomaly-codes.md) for built-in and custom anomaly codes, [docs/anydiff/user-guide.md](../docs/anydiff/user-guide.md#5-writing-rules-rules) for writing your own rules, [docs/anydiff/references.md](../docs/anydiff/references.md) for all `.anydiff.yaml` and `rules:` fields, and [docs/anydiff/hook-data-reference.md](../docs/anydiff/hook-data-reference.md) for the exact `data.digest` and `data.anomalies` fields available in `when:` expressions for each adapter.
