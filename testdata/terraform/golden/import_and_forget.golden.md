# anydiff Summary (terraform)

- **Tool:** `terraform 1.10.2` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 0 | 1 | 0 | 3 | 0 | 0 | 3 | 8 | 0 |

## Anomalies (3)

- **[CRITICAL] TF_DESTRUCTIVE_STATEFUL_CHANGE** `module.legacy.aws_db_instance.imported_replace` (STATEFUL): Stateful resource module.legacy.aws_db_instance.imported_replace is scheduled for destroy-before-create replacement.
  - Recommendation: Verify backups, lifecycle prevent_destroy, or moved blocks before applying.
- **[HIGH] TF_DESTRUCTIVE_STATEFUL_CHANGE** `module.legacy.aws_s3_bucket.staging_logs` (STATEFUL): Stateful resource module.legacy.aws_s3_bucket.staging_logs is scheduled for create-before-destroy replacement (original instance is destroyed; check data-loss and naming-collision risk).
  - Recommendation: Verify backups, lifecycle prevent_destroy, or moved blocks before applying.
- **[MEDIUM] TF_UNKNOWN_REPLACE_TRIGGER** `module.network.aws_subnet.cascade` (NETWORK): Replacement of module.network.aws_subnet.cascade is triggered by an attribute that is (known after apply).
  - Evidence: `replace_paths=[["vpc_id"]]`
  - Recommendation: Verify upstream computed dependencies causing replacement before applying.

### Anomaly Glossary

- **TF_DESTRUCTIVE_STATEFUL_CHANGE** *(Destructive Stateful Change — `builtin`)*: A stateful resource (database, storage bucket, disk, or encryption key) is scheduled for permanent deletion or replacement, risking data loss or service disruption.
- **TF_UNKNOWN_REPLACE_TRIGGER** *(Unknown Replace Trigger — `builtin`)*: A force-new attribute listed in replace_paths resolves to (known after apply), indicating an upstream computed change may cascade into resource replacement.

## Destructions & Replacements

### Replacements (4)

- `module.legacy.aws_db_instance.imported_replace` (`destroy_before_create`, `STATEFUL`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["engine"]]`
  - Diff: `endpoint`: `null` -> `(known after apply)`; `engine`: `"postgres"` -> `"mysql"`
- `module.legacy.aws_s3_bucket.staging_logs` (`create_before_destroy`, `STATEFUL`, reason: `replace_by_request`)
  - Replace paths: `[["bucket"]]`
  - Note: Create-before-destroy replacement: original instance is still destroyed and may face naming-collision or overlap risks.
  - Diff: `bucket`: `"staging-logs-v1"` -> `"staging-logs-v2"`
- `module.network.aws_subnet.cascade` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`, unknown_replace_trigger: `true`)
  - Replace paths: `[["vpc_id"]]`
  - Diff: `vpc_id`: `"vpc-111"` -> `(known after apply)`
- `module.network.aws_subnet.private[1]` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `arn`: `"arn:aws:ec2:us-east-1:123:subnet/sub-1"` -> `(known after apply)`; `cidr_block`: `"10.0.2.0/24"` -> `"10.0.3.0/24"`

### Pure Removals (1)

- `module.network.aws_subnet.private[2]` (`NETWORK`, reason: `delete_because_count_index`) [`cidr_block="10.0.4.0/24"`]

### Forgets (1)

- `module.legacy.aws_sqs_queue.deprecated` (`STANDARD`): Removed from state only; real infrastructure untouched.

## Creations & Imports

### Imports (3)

- `module.legacy.aws_db_instance.imported_replace` (id: `legacy-db-1`, actions: `delete,create`, `STATEFUL`)
  - Changed keys: `endpoint`, `engine`
  - Diff: `endpoint`: `null` -> `(known after apply)`; `engine`: `"postgres"` -> `"mysql"`
- `module.legacy.aws_s3_bucket.archive` (id: `corp-legacy-archive`, actions: `no-op`, `STATEFUL`)
- `module.legacy.aws_security_group.imported_sg` (id: `sg-0123456789abcdef0`, actions: `update`, `SECURITY`)
  - Changed keys: `description`
  - Diff: `description`: `"old desc"` -> `"managed by terraform"`

## Updates (1)

- `module.legacy.aws_security_group.imported_sg` (`SECURITY`) keys: `description`
  - Diff: `description`: `"old desc"` -> `"managed by terraform"`
