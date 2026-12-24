# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 4 | 0 | 0 | 0 | 0 | 0 | 3 | 2 | 11 | 2 |

## Anomalies (2)

- **[CRITICAL] TF_COUNT_INDEX_SHIFT** `module.network.aws_subnet.private` (NETWORK): Removing 2 tail count element(s) on module.network.aws_subnet.private caused lower indices to shift by offset 2.
  - Evidence: `offset=2`, `shifted_pairs=[{"changed_key_similarity":1,"from":"index[3].before","matched_identity_fields":["cidr_block=10.0.3.0/24"],"to":"index[1].after"},{"changed_key_similarity":1,"from":"index[4].before","matched_identity_fields":["cidr_block=10.0.4.0/24"],"to":"index[2].after"}]`, `tail_events=["module.network.aws_subnet.private[3] (delete_because_count_index)","module.network.aws_subnet.private[4] (delete_because_count_index)"]`
  - Recommendation: Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.
- **[HIGH] TF_COUNT_INDEX_SHIFT** `module.compute.aws_instance.worker` (STANDARD): Removing 1 tail count element(s) on module.compute.aws_instance.worker caused lower indices to shift by offset 1.
  - Evidence: `offset=1`, `shifted_pairs=[{"changed_key_similarity":1,"from":"index[2].before","matched_identity_fields":["name=worker-2"],"to":"index[1].after"}]`, `tail_events=["module.compute.aws_instance.worker[2] (delete_because_count_index)"]`
  - Recommendation: Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.

### Anomaly Glossary

- **TF_COUNT_INDEX_SHIFT** *(Count Index Shift — `builtin`)*: Removing or inserting an element in a count-indexed resource or module shifted subsequent numeric indices, causing unexpected updates or replacements.

## Destructions & Replacements

### Replacements (2)

- `module.network.aws_subnet.private[1]` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `arn`: `"arn:sub:1"` -> `(known after apply)`; `availability_zone`: `"us-east-1b"` -> `"us-east-1d"`; `cidr_block`: `"10.0.1.0/24"` -> `"10.0.3.0/24"`
- `module.network.aws_subnet.private[2]` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `arn`: `"arn:sub:2"` -> `(known after apply)`; `availability_zone`: `"us-east-1c"` -> `"us-east-1e"`; `cidr_block`: `"10.0.2.0/24"` -> `"10.0.4.0/24"`

### Pure Removals (4)

- `module.network.aws_subnet.private[3]` (`NETWORK`, reason: `delete_because_count_index`) [`arn="arn:sub:3"`, `cidr_block="10.0.3.0/24"`]
- `module.network.aws_subnet.private[4]` (`NETWORK`, reason: `delete_because_count_index`) [`arn="arn:sub:4"`, `cidr_block="10.0.4.0/24"`]
- `module.network.aws_subnet.public[2]` (`NETWORK`, reason: `delete_because_count_index`) [`cidr_block="10.1.2.0/24"`]
- `module.compute.aws_instance.worker[2]` (`STANDARD`, reason: `delete_because_count_index`) [`name="worker-2"`]

## Updates (2)

- `module.network.aws_subnet.public[0]` (`NETWORK`) keys: `tags`
  - Diff: `tags`: `{"team":"core"}` -> `{"team":"platform"}`
- `module.compute.aws_instance.worker[1]` (`STANDARD`) keys: `availability_zone`, `name`
