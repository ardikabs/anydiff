# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Redacted Sensitive Fields:** `11`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 1 | 0 | 0 | 0 | 0 | 1 | 0 | 3 | 2 |

## Anomalies (1)

- **[MEDIUM] TF_OUT_OF_BAND_DRIFT** `module.app.aws_secretsmanager_secret_version.api` (STANDARD): Out-of-band drift detected on module.app.aws_secretsmanager_secret_version.api.
  - Recommendation: Review external console/API changes before reconciling state.

### Anomaly Glossary

- **TF_OUT_OF_BAND_DRIFT** *(Out-of-Band Drift — `builtin`)*: Live cloud infrastructure differs from the prior Terraform state due to changes made outside Terraform.

## Updates (2)

- `module.db.aws_db_instance.primary` (`STATEFUL`) keys: `legacy_secret`, `password`, `replica_token`, `rotated_key`
  - Diff: `legacy_secret`: `[REDACTED]` -> `[REDACTED]` (value_changed: true); `password`: `[REDACTED]` -> `[REDACTED]` (value_changed: true); `replica_token`: `[REDACTED]` -> `[REDACTED]` (value_changed: true); `rotated_key`: `[REDACTED]` -> `(known after apply)` (value_changed: null)
- `module.app.aws_ecs_task_definition.worker` (`STANDARD`) keys: `auth`, `env_vars`

## Out-of-Band Drift (1)

- `module.app.aws_secretsmanager_secret_version.api` (`STANDARD`, actions: `update`, keys: `secret_string`, `version_id`)

## Output Changes (2)

- `computed_api_token` (actions: `update`, sensitive: `true`, after_unknown: `true`, value_changed: `null`)
- `root_db_password` (actions: `update`, sensitive: `true`, value_changed: `true`)
