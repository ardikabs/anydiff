# anydiff Summary (terraform)

- **Tool:** `terraform 1.9.8` | **Format:** `1.2` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| create | delete | drift | forget | formatting_only_skipped | import | moved | no_op_skipped | replace | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 | 3 | 2 |

## Updates (2)

- `module.app.aws_iam_role_policy.mixed_attr_update` (`SECURITY`) keys: `name`
  - Diff: `name`: `"mixed-v1"` -> `"mixed-v2"`
- `module.app.aws_iam_role_policy.worker` (`SECURITY`) keys: `policy`
  - Diff: `policy`: +Statement[Sid=AuditLogs]={"Action":"logs:CreateLogStream","Effect":"Allow","Resource":"*","Sid":"AuditLogs"}, ~Statement[Sid=ReadBuckets].Resource: "arn:aws:s3:::app/*" -> "*"
