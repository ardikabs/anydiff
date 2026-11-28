# anydiff Summary (repo)

- **Tool:** `git` | **Format:** `unified-diff` | **Analyzer:** `0.1.0`
- **Status:** Changes detected.

| additions | deletions | files_added | files_changed | files_deleted | files_modified | files_renamed | lockfiles_changed | version_changes |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 9 | 9 | 0 | 4 | 0 | 4 | 0 | 1 | 8 |

## Anomalies (8)

- **[HIGH] REPO_SENSITIVE_FILE_MODIFIED** `.github/workflows/ci.yml` (SECURITY): Security-sensitive ci file .github/workflows/ci.yml was modified (+2/-2).
  - Evidence: `additions=2`, `category="ci"`, `deletions=2`, `status="modified"`
  - Recommendation: Require security or codeowner approval to verify CI/CD, build, and policy integrity.
- **[HIGH] REPO_SENSITIVE_FILE_MODIFIED** `Dockerfile` (SECURITY): Security-sensitive container file Dockerfile was modified (+2/-2).
  - Evidence: `additions=2`, `category="container"`, `deletions=2`, `status="modified"`
  - Recommendation: Require security or codeowner approval to verify CI/CD, build, and policy integrity.
- **[HIGH] REPO_MAJOR_VERSION_BUMP** `go.mod` (STANDARD): Major version upgrade for github.com/gin-gonic/gin (go) in go.mod: v1.9.1 -> v2.0.0.
  - Evidence: `component="github.com/gin-gonic/gin"`, `ecosystem="go"`, `from_version="v1.9.1"`, `to_version="v2.0.0"`
  - Recommendation: Review upstream changelogs and breaking-change migration guides before merging.
- **[HIGH] REPO_VERSION_DOWNGRADE** `go.mod` (STANDARD): Version downgrade for github.com/stretchr/testify (go) in go.mod: v1.9.0 -> v1.8.4.
  - Evidence: `component="github.com/stretchr/testify"`, `ecosystem="go"`, `from_version="v1.9.0"`, `to_version="v1.8.4"`
  - Recommendation: Verify the downgrade is an intentional rollback and does not reintroduce known bugs or CVEs.
- **[MEDIUM] REPO_UNPINNED_DEPENDENCY** `.github/workflows/ci.yml` (SECURITY): Unpinned github-actions reference for actions/checkout in .github/workflows/ci.yml (main).
  - Evidence: `component="actions/checkout"`, `ecosystem="github-actions"`, `version="main"`
  - Recommendation: Pin to an immutable release tag, constrained version, or SHA digest for reproducible builds.
- **[MEDIUM] REPO_UNPINNED_DEPENDENCY** `Dockerfile` (SECURITY): Unpinned docker reference for alpine in Dockerfile (latest).
  - Evidence: `component="alpine"`, `ecosystem="docker"`, `version="latest"`
  - Recommendation: Pin to an immutable release tag, constrained version, or SHA digest for reproducible builds.
- **[MEDIUM] REPO_VERSION_DRIFT** `go`: Version drift for go across 3 files (.github/workflows/ci.yml=1.23, Dockerfile=1.24, go.mod=1.26).
  - Evidence: `component="go"`, `files=[".github/workflows/ci.yml","Dockerfile","go.mod"]`, `versions=[{"ecosystem":"github-actions","file":".github/workflows/ci.yml","version":"1.23"},{"ecosystem":"docker","file":"Dockerfile","version":"1.24"},{"ecosystem":"go","file":"go.mod","version":"1.26"}]`
  - Recommendation: Align component and runtime versions across manifests, Dockerfiles, and CI workflows.
- **[MEDIUM] REPO_LOCKFILE_ONLY_CHANGE** `package-lock.json` (STANDARD): Lockfile package-lock.json (npm) changed (+1/-1) without a corresponding manifest change.
  - Evidence: `additions=1`, `deletions=1`, `ecosystem="npm"`
  - Recommendation: Verify why the lockfile changed independently of its manifest and inspect resolved dependency checksums or sources.

### Anomaly Glossary

- **REPO_MAJOR_VERSION_BUMP** *(Major Version Bump — `builtin`)*: A direct dependency, runtime, container base image, or Helm chart underwent a breaking major semantic version upgrade.
- **REPO_SENSITIVE_FILE_MODIFIED** *(Sensitive File Modified — `builtin`)*: A security-sensitive repository control file (CI workflow, CODEOWNERS, Dockerfile, Makefile, or anydiff configuration) was added, modified, renamed, or deleted.
- **REPO_VERSION_DOWNGRADE** *(Version Downgrade — `builtin`)*: A dependency, runtime, container base image, or Helm chart version was downgraded to an older release.
- **REPO_LOCKFILE_ONLY_CHANGE** *(Lockfile-Only Modification — `builtin`)*: A dependency lockfile was modified without a corresponding manifest change in the same diff.
- **REPO_UNPINNED_DEPENDENCY** *(Unpinned Dependency Reference — `builtin`)*: A dependency, container base image, or GitHub Action uses a floating branch, :latest/untagged image, or wildcard version instead of a pinned version or digest.
- **REPO_VERSION_DRIFT** *(Cross-File Version Drift — `builtin`)*: Conflicting target versions were specified for the same runtime or component across multiple files in the diff.

## Version Changes (8)

| File | Ecosystem | Component | From | To | Bump | Direct |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `.github/workflows/ci.yml` | `github-actions` | `actions/checkout` | `v4` | `main` | `unpinned` | `true` |
| `.github/workflows/ci.yml` | `github-actions` | `go` | `1.22` | `1.23` | `minor` | `true` |
| `Dockerfile` | `docker` | `alpine` | `3.19` | `latest` | `unpinned` | `true` |
| `Dockerfile` | `docker` | `golang` | `1.23` | `1.24` | `minor` | `true` |
| `go.mod` | `go` | `github.com/gin-gonic/gin` | `v1.9.1` | `v2.0.0` | `major` | `true` |
| `go.mod` | `go` | `github.com/stretchr/testify` | `v1.9.0` | `v1.8.4` | `downgrade` | `true` |
| `go.mod` | `go` | `go` | `1.24` | `1.26` | `minor` | `true` |
| `go.mod` | `go` | `golang.org/x/sys` | `v0.18.0` | `v1.0.0` | `major` | `false` |

## Lockfile Summaries (1)

| Path | Ecosystem | Additions | Deletions | Matching Manifest |
| :--- | :--- | ---: | ---: | :--- |
| `package-lock.json` | `npm` | 1 | 1 | `false` |

## Changed Files (4)

- `.github/workflows/ci.yml` (`modified`, `ci`, `SECURITY`, +2/-2)
- `Dockerfile` (`modified`, `container`, `SECURITY`, +2/-2)
- `go.mod` (`modified`, `manifest`, `STANDARD`, +4/-4)
- `package-lock.json` (`modified`, `lockfile`, `STANDARD`, +1/-1)
