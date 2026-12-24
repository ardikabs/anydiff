# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2 | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |

## Anomalies (1)

- **[HIGH] TF_INCOMPLETE_REPETITION_MIGRATION** `module.network.aws_subnet.isolated` (NETWORK): Repetition mode switched on module.network.aws_subnet.isolated without moved blocks (2 delete, 2 create).
  - Evidence: `create_addresses=["module.network.aws_subnet.isolated[\"az1\"]","module.network.aws_subnet.isolated[\"az2\"]"]`, `delete_addresses=["module.network.aws_subnet.isolated[0]","module.network.aws_subnet.isolated[1]"]`
  - Recommendation: Add moved blocks to migrate existing state instances across count/for_each repetition modes without destruction.

### Anomaly Glossary

- **TF_INCOMPLETE_REPETITION_MIGRATION** *(Incomplete Repetition Migration — `builtin`)*: A resource switched between count and for_each (or single-instance) without moved blocks, causing Terraform to delete old state instances and create new ones.

## Destructions & Replacements

### Pure Removals (2)

- `module.network.aws_subnet.isolated[0]` (`NETWORK`, reason: `delete_because_wrong_repetition`) [`cidr_block="10.9.0.0/24"`]
- `module.network.aws_subnet.isolated[1]` (`NETWORK`, reason: `delete_because_wrong_repetition`) [`cidr_block="10.9.1.0/24"`]

## Creations & Imports

### Existing Module Additions (2)

- `module.network.aws_subnet.isolated["az1"]` (`NETWORK`) [`cidr_block="10.9.0.0/24"`]
- `module.network.aws_subnet.isolated["az2"]` (`NETWORK`) [`cidr_block="10.9.1.0/24"`]
