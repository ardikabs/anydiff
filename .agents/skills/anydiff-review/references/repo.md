# Repository (`adapter: "repo"`) Change Audit Guide

For anomaly meanings and remediations, follow `anomaly_glossary` (`### Anomaly Glossary` in Markdown). Apply the rules below when auditing `changes`:

## `changes` Triage
- **`version_changes`:**
  - Focus on `bump_type` values `major`, `downgrade`, and `unpinned` (`direct: true` first), and cross-check conflicting versions for the same component across files.
- **`lockfile_summaries`:**
  - Check `has_matching_manifest`: if `false`, verify why the lockfile changed without a manifest change and confirm resolved sources/checksums.
- **`files`:**
  - Review `SECURITY` (`ci`, `CODEOWNERS`, `Dockerfile*`, `Makefile`, `.anydiff.yaml`) and `STATEFUL` (`migrations/*`, `*.sql`) entries closely, noting `+additions/-deletions` and renames (`old_path -> path`).
  - Summarize `collapsed: true` groups using `count` and `sample_paths`.
