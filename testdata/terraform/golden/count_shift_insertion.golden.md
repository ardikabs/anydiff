# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 2 | 4 | 0 |

## Anomalies (1)

- **[CRITICAL] TF_COUNT_INDEX_SHIFT** `module.network.aws_subnet.app` (NETWORK): Inserting count element(s) on module.network.aws_subnet.app caused existing indices to shift by offset 1 (1 tail creation(s)).
  - Evidence: `offset=1`, `shifted_pairs=[{"changed_key_similarity":1,"from":"index[1].before","matched_identity_fields":["cidr_block=10.2.10.0/24"],"to":"index[2].after"},{"changed_key_similarity":1,"from":"index[2].before","matched_identity_fields":["cidr_block=10.2.20.0/24"],"to":"index[3].after"}]`, `tail_events=["module.network.aws_subnet.app[3] (create)"]`
  - Recommendation: Hold apply. Refactor from count (list) to for_each (map keyed by stable identifier) and add moved blocks.

### Anomaly Glossary

- **TF_COUNT_INDEX_SHIFT** *(Count Index Shift — `builtin`)*: Removing or inserting an element in a count-indexed resource or module shifted subsequent numeric indices, causing unexpected updates or replacements.

## Destructions & Replacements

### Replacements (2)

- `module.network.aws_subnet.app[1]` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `availability_zone`: `"us-east-1b"` -> `"us-east-1a"`; `cidr_block`: `"10.2.10.0/24"` -> `"10.2.1.0/24"`; `id`: `"sub-10"` -> `(known after apply)`
- `module.network.aws_subnet.app[2]` (`destroy_before_create`, `NETWORK`, reason: `replace_because_cannot_update`)
  - Replace paths: `[["cidr_block"]]`
  - Diff: `availability_zone`: `"us-east-1c"` -> `"us-east-1b"`; `cidr_block`: `"10.2.20.0/24"` -> `"10.2.10.0/24"`; `id`: `"sub-20"` -> `(known after apply)`

## Creations & Imports

### Existing Module Additions (1)

- `module.network.aws_subnet.app[3]` (`NETWORK`) [`cidr_block="10.2.20.0/24"`]
