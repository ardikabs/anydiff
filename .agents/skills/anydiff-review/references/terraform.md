# Terraform (`adapter: "terraform"`) Change Audit Guide

For anomaly meanings and remediations, follow `anomaly_glossary` (`### Anomaly Glossary` in Markdown). Apply the rules below when auditing `changes`:

## `changes` Triage
- **`destructions.replacements`:**
  - `destroy_before_create` carries explicit downtime risk—cite `action_reason` and `replace_paths`; recommend `create_before_destroy` or a phased cutover for `STATEFUL`/`NETWORK` resources.
  - `create_before_destroy` reduces downtime, but check for static name/port/EIP collisions during overlap.
- **`destructions.pure_removals` & `forgets`:**
  - On `pure_removals`, cite `action_reason` (`delete_because_no_resource_config`, `delete_because_count_index`, `delete_because_wrong_repetition`) to distinguish intentional decommissioning from accidental removal or index shifts.
  - On `forgets` (`removed { lifecycle { destroy = false } }`), remind the author that the live cloud resource stays running outside Terraform governance.
- **`creations`:**
  - `fresh_modules`: Review at module level (`source`, `version_constraint`, `resource_count`, `risk_tiers`); flag unpinned Git refs (`main`/`master`) or missing version constraints.
  - `existing_module_additions` & `standalone_root`: Highlight root-level (`module_address == ""`) additions vs. incremental module growth.
  - `imports`: Verify `import_id` and ensure no unexpected replacement accompanies the import.
- **`updates`, `moves`, `drift`, `output_changes`, `failed_checks`:**
  - `anydiff` suppresses formatting-only IAM JSON noise (`stats.formatting_only_skipped`); treat remaining `json_diff` entries as real structural policy changes.
  - Summarize `collapsed: true` groups using `count`, `sample_addresses`, and `changed_keys`.
