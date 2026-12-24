# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 20 | 1 | 1 | 0 | 0 | 0 | 1 | 0 | 0 | 23 | 1 |

## Anomalies (5)

- **[CRITICAL] TF_DESTRUCTIVE_STATEFUL_CHANGE** `module.legacy.aws_s3_bucket.retired` (STATEFUL): Stateful resource module.legacy.aws_s3_bucket.retired is scheduled for permanent destruction.
  - Recommendation: Verify backups or use a removed block if the resource should only leave Terraform state.
- **[HIGH] TF_FAILED_CHECK** `check.tls_cert_expiry`: Terraform check check.tls_cert_expiry reported status "fail".
  - Evidence: `messages=["Certificate expires in less than 14 days."]`
  - Recommendation: Resolve the failing check condition before applying.
- **[HIGH] TF_OUT_OF_BAND_DRIFT** `module.app.aws_security_group.web` (SECURITY): Out-of-band drift detected on module.app.aws_security_group.web.
  - Recommendation: Review external console/API changes before reconciling state.
- **[MEDIUM] TF_MOVED_WITH_MUTATION** `module.app.aws_instance.api` (STANDARD): Resource moved from module.app.aws_instance.web to module.app.aws_instance.api with accompanying state/attribute changes.
  - Recommendation: Verify that attribute mutations or replacements accompanying this moved block are intentional.
- **[MEDIUM] TF_BREAKING_OUTPUT_CHANGE** `output.legacy_endpoint`: Root output "legacy_endpoint" is being deleted.
  - Recommendation: Verify no downstream workspaces consume this output via terraform_remote_state.

### Anomaly Glossary

- **TF_DESTRUCTIVE_STATEFUL_CHANGE** *(Destructive Stateful Change — `builtin`)*: A stateful resource (database, storage bucket, disk, or encryption key) is scheduled for permanent deletion or replacement, risking data loss or service disruption.
- **TF_FAILED_CHECK** *(Failed Condition Check — `builtin`)*: A Terraform check block, precondition, or postcondition evaluated to fail or error during planning.
- **TF_OUT_OF_BAND_DRIFT** *(Out-of-Band Drift — `builtin`)*: Live cloud infrastructure differs from the prior Terraform state due to changes made outside Terraform.
- **TF_BREAKING_OUTPUT_CHANGE** *(Breaking Output Change — `builtin`)*: A root module output is being deleted, which can break downstream workspaces reading it via terraform_remote_state.
- **TF_MOVED_WITH_MUTATION** *(Moved Resource With Mutation — `builtin`)*: A resource addressed via a moved block also undergoes an update, replacement, or deletion in the same plan rather than a pure state-only rename.

## Destructions & Replacements

### Pure Removals (1)

- `module.legacy.aws_s3_bucket.retired` (`STATEFUL`, reason: `delete_because_no_resource_config`) [`bucket="corp-retired-data"`]

## Creations & Imports

### Existing Module Additions (1)

- `[COLLAPSED x20]` `module.network` (`aws_route`, `NETWORK`) samples: `module.network.aws_route.private["r01"]`, `module.network.aws_route.private["r02"]`

## Updates (1)

- `module.app.aws_instance.api` (`STANDARD`) keys: `instance_type`

## Moves (2)

- `module.app.aws_iam_role.worker` -> `module.app.aws_iam_role.jobs_worker`
- `module.app.aws_instance.web` -> `module.app.aws_instance.api` `[MUTATION]`

## Out-of-Band Drift (1)

- `module.app.aws_security_group.web` (`SECURITY`, actions: `update`, keys: `ingress`)

## Output Changes (1)

- `legacy_endpoint` (actions: `delete`, sensitive: `false`)

## Failed Checks (1)

- `check.tls_cert_expiry` (`fail`)
  - Certificate expires in less than 14 days.
