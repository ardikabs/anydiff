# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 2 | 0 | 0 | 0 | 0 | 0 | 2 | 1 | 6 | 1 |

## Anomalies (1)

- **[CRITICAL] TF_COUNT_INDEX_SHIFT** `module.service` (NETWORK): Module-level count index shift detected on module.service (offset 1 across 2 resource group(s)).
  - Evidence: `affected_resources=["aws_ecs_service.api","aws_subnet.priv"]`, `offset=1`, `shifted_pairs=[{"changed_key_similarity":1,"from":"index[2].before","matched_identity_fields":["name=svc-2"],"resource":"aws_ecs_service.api","to":"index[1].after"},{"changed_key_similarity":1,"from":"index[2].before","matched_identity_fields":["cidr_block=10.3.2.0/24"],"resource":"aws_subnet.priv","to":"index[1].after"}]`, `tail_events=["module.service[2].aws_ecs_service.api (delete_because_no_module)","module.service[2].aws_subnet.priv (delete_because_no_module)"]`
  - Recommendation: Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.

### Anomaly Glossary

- **TF_COUNT_INDEX_SHIFT** *(Count Index Shift — `builtin`)*: Removing or inserting an element in a count-indexed resource or module shifted subsequent numeric indices, causing unexpected updates or replacements.

## Destructions & Replacements

### Replacements (1)

- `module.service[1].aws_subnet.priv` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `arn`: `"arn:s1"` -> `(known after apply)`; `cidr_block`: `"10.3.1.0/24"` -> `"10.3.2.0/24"`

### Pure Removals (2)

- `module.service[2].aws_subnet.priv` (`NETWORK`, reason: `delete_because_no_module`) [`arn="arn:s2"`, `cidr_block="10.3.2.0/24"`]
- `module.service[2].aws_ecs_service.api` (`STANDARD`, reason: `delete_because_no_module`) [`name="svc-2"`]

## Updates (1)

- `module.service[1].aws_ecs_service.api` (`STANDARD`) keys: `name`
