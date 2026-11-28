# Kubernetes (`adapter: "kubernetes"`) Change Audit Guide

For anomaly meanings and remediations, follow `anomaly_glossary` (`### Anomaly Glossary` in Markdown). Apply the rules below when auditing `changes`:

## `changes` Triage
- Check `changes.mode`: `"diff"` (`--base` vs `--input`) vs. `"snapshot"` (single manifest set).
- **`deleted` (`diff` mode):** Flag any deleted `STATEFUL` (`StatefulSet`, `PVC`, `PV`, `Namespace`, `CRD`) or `NETWORK` (`Service`, `Ingress`, `Gateway`) resource for backup, reclaim-policy, and traffic-impact verification.
- **`updated` (`diff` mode):**
  - Inspect `changed_keys` and `diff` on `STATEFUL`, `SECURITY`, and `NETWORK` objects closely.
  - For `kind: Secret` updates (`value_changed: true` with `"[REDACTED]"`), verify dependent Deployments/StatefulSets reload or roll out cleanly.
- **`created` / `inspected`:**
  - Review `SECURITY` objects (`Role`, `ClusterRole`, `RoleBinding`, `ClusterRoleBinding`, `NetworkPolicy`) for least-privilege scope.
  - Summarize `collapsed: true` groups using `count`, `sample_addresses`, and `changed_keys`.
