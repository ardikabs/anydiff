# anydiff Summary (terraform)

- **Tool:** `opentofu 1.8.3` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 3 | 1 |

## Destructions & Replacements

### Forgets (1)

- `module.app.aws_sqs_queue.old_events` (`STANDARD`): Removed from state only; real infrastructure untouched.

## Creations & Imports

### Fresh Modules (1)

| Module | Source | Version | Resources | Risk Tiers |
| :--- | :--- | :--- | ---: | :--- |
| `module.k8s` | `registry.opentofu.org/corp/eks-workload/kubernetes` | `~> 1.5.0` | 1 | STATEFUL |

## Updates (1)

- `module.app.aws_iam_role.worker` (`SECURITY`) keys: `assume_role_policy`
  - Diff: `assume_role_policy`: ~Statement[Sid=Assume].Action: "sts:AssumeRole" -> "sts:AssumeRoleWithWebIdentity"
