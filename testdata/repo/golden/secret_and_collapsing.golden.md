# anydiff Summary (repo)

- **Tool:** `git` | **Format:** `unified-diff` | **Analyzer:** `0.1.0`
- **Redacted Sensitive Fields:** `2`
- **Status:** Changes detected.

| additions | deletions | files_added | files_changed | files_deleted | files_modified | files_renamed | lockfiles_changed | version_changes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 18 | 0 | 8 | 8 | 0 | 0 | 0 | 0 | 0 |

## Anomalies (2)

- **[CRITICAL] REPO_POSSIBLE_SECRET_ADDED** `certs/deploy_key.pem` (STANDARD): Detected and redacted 1 added private_key secret match(es) in certs/deploy_key.pem.
  - Evidence: `line_numbers=[1]`, `occurrences=1`, `pattern="private_key"`
  - Recommendation: Revoke and rotate the exposed credential immediately, remove it from git history, and inject secrets via a secret manager.
- **[CRITICAL] REPO_POSSIBLE_SECRET_ADDED** `config/aws.env` (STANDARD): Detected and redacted 1 added aws_access_key secret match(es) in config/aws.env.
  - Evidence: `line_numbers=[2]`, `occurrences=1`, `pattern="aws_access_key"`
  - Recommendation: Revoke and rotate the exposed credential immediately, remove it from git history, and inject secrets via a secret manager.

### Anomaly Glossary

- **REPO_POSSIBLE_SECRET_ADDED** *(Possible Secret Added — `builtin`)*: A high-confidence secret pattern (private key header, cloud access key, token, or credential assignment) was detected on an added diff line and immediately redacted.

## Changed Files (3)

- `certs/deploy_key.pem` (`added`, `other`, `STANDARD`, +4/-0)
- `config/aws.env` (`added`, `other`, `STANDARD`, +2/-0)
- `[COLLAPSED x6]` `docs` (`added`, `docs`, `STANDARD`, +12/-0) samples: `docs/guide-01.md`, `docs/guide-02.md`
