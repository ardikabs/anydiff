# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 7 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 8 | 1 |

## Anomalies (2)

- **[HIGH] TF_STANDALONE_NEW_RESOURCE** `aws_s3_bucket.adhoc_exports` (STATEFUL): New resource aws_s3_bucket.adhoc_exports created directly in root module outside any module.
  - Recommendation: Encapsulate root resources inside a reusable module unless intentionally standalone.
- **[LOW] TF_STANDALONE_RESOURCE_CHANGE** `aws_instance.legacy_bastion` (STANDARD): Root-level standalone resource aws_instance.legacy_bastion is being updated.
  - Recommendation: Verify root-level infrastructure changes directly or migrate to a module.

### Anomaly Glossary

- **TF_STANDALONE_NEW_RESOURCE** *(Standalone New Root Resource — `builtin`)*: A non-allowlisted resource is being created directly in the root module instead of inside a reusable module.
- **TF_STANDALONE_RESOURCE_CHANGE** *(Standalone Root Resource Change — `builtin`)*: An existing non-allowlisted resource defined directly in the root module is being updated, replaced, or deleted.

## Creations & Imports

### Fresh Modules (2)

| Module | Source | Version | Resources | Risk Tiers |
| :--- | :--- | :--- | ---: | :--- |
| `module.app["prod"]` | `registry.terraform.io/corp/service-app/aws` | `~> 2.0` | 2 | STATEFUL, SECURITY |
| `module.a.module.flow_logs` | `git::https://example.com/terraform-flow-logs.git?ref=v1.4.0` | `>= 1.4.0` | 2 | SECURITY, STANDARD |

### Existing Module Additions (1)

- `module.a.module.b[0].aws_subnet.extra` (`NETWORK`) [`cidr_block="10.20.4.0/24"`]

### Standalone Root Creations (2)

- `aws_s3_bucket.adhoc_exports` (`STATEFUL`) [`bucket="corp-adhoc-exports"`]
- `random_id.suffix` (`STANDARD`)

## Updates (1)

- `aws_instance.legacy_bastion` (`STANDARD`) keys: `instance_type`
