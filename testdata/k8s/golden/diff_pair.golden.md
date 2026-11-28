# anydiff Summary (kubernetes)

- **Tool:** `kubernetes` | **Format:** `yaml/v1` | **Analyzer:** `0.1.0`
- **Redacted Sensitive Fields:** `3`
- **Status:** Changes detected.

| create | delete | inspected | no_op_skipped | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 6 | 2 | 0 | 1 | 12 | 3 |

## Anomalies (3)

- **[CRITICAL] K8S_IMMUTABLE_FIELD_CHANGE** `apps/v1/Deployment/prod/api` (STANDARD): Deployment apps/v1/Deployment/prod/api modifies immutable field(s): spec.selector.
  - Evidence: `immutable_fields=["spec.selector"]`
  - Recommendation: Revert immutable field edits or plan a controlled replacement/migration (for example, blue-green deployment or orphan+recreate).
- **[CRITICAL] K8S_STATEFUL_WORKLOAD_REMOVAL** `apps/v1/StatefulSet/prod/postgres` (STATEFUL): Stateful resource apps/v1/StatefulSet/prod/postgres (StatefulSet) is removed in target manifests.
  - Evidence: `kind="StatefulSet"`
  - Recommendation: Verify persistent backups, reclaim policies, and downstream dependents before deleting stateful Kubernetes resources.
- **[CRITICAL] K8S_STATEFUL_WORKLOAD_REMOVAL** `v1/PersistentVolumeClaim/prod/postgres-data` (STATEFUL): Stateful resource v1/PersistentVolumeClaim/prod/postgres-data (PersistentVolumeClaim) is removed in target manifests.
  - Evidence: `kind="PersistentVolumeClaim"`
  - Recommendation: Verify persistent backups, reclaim policies, and downstream dependents before deleting stateful Kubernetes resources.

### Anomaly Glossary

- **K8S_IMMUTABLE_FIELD_CHANGE** *(Immutable Field Change — `builtin`)*: An updated Kubernetes manifest modifies an immutable field (such as spec.selector, StatefulSet volumeClaimTemplates, Service clusterIP, PVC storageClassName/accessModes, or Job template), which Kubernetes API server admission will reject unless the resource is recreated.
- **K8S_STATEFUL_WORKLOAD_REMOVAL** *(Stateful Workload or Namespace Removal — `builtin`)*: A StatefulSet, PersistentVolumeClaim, PersistentVolume, Namespace, or CustomResourceDefinition is absent from the target manifests and scheduled for deletion, risking data loss or cascading teardown.

**Mode:** `diff`

## Deleted (2)

- `apps/v1/StatefulSet/prod/postgres` (`STATEFUL`) [`images=["postgres:16.2"]`, `replicas=1`]
- `v1/PersistentVolumeClaim/prod/postgres-data` (`STATEFUL`) [`storage_class="gp3"`]

## Created (1)

- `[COLLAPSED x6]` `v1/ConfigMap` (`prod`, `STANDARD`) samples: `v1/ConfigMap/prod/shard-01`, `v1/ConfigMap/prod/shard-02`

## Updated (3)

- `v1/Secret/prod/db-creds` (`SECURITY`) keys: `data.password`
  - Diff: `data.password`: `[REDACTED]` -> `[REDACTED]` (value_changed: true)
- `apps/v1/Deployment/prod/api` (`STANDARD`) keys: `spec.selector.matchLabels.track`, `spec.template.metadata.labels.track`, `spec.template.spec.containers[name=api].image`
- `v1/ConfigMap/prod/app-config` (`STANDARD`) keys: `data.log_level`
