# anydiff Summary (kubernetes)

- **Tool:** `kubernetes` | **Format:** `yaml/v1` | **Analyzer:** `0.1.0`
- **Redacted Sensitive Fields:** `5`
- **Status:** No changes detected.

| create | delete | inspected | no_op_skipped | total_evaluated | update |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 6 | 0 | 6 | 0 |

## Anomalies (6)

- **[CRITICAL] K8S_PRIVILEGED_CONTAINER** `apps/v1/Deployment/prod/privileged-api` (STANDARD): Deployment apps/v1/Deployment/prod/privileged-api configures privileged or host-level security settings (hostNetwork=true, api:privileged=true, api:capability=NET_ADMIN).
  - Evidence: `triggers=["hostNetwork=true","api:privileged=true","api:capability=NET_ADMIN"]`
  - Recommendation: Disable privileged mode and host namespaces, enforce allowPrivilegeEscalation: false and runAsNonRoot: true, and drop ALL capabilities.
- **[HIGH] K8S_CLUSTER_ADMIN_BINDING** `rbac.authorization.k8s.io/v1/ClusterRoleBinding/admins-binding` (SECURITY): ClusterRoleBinding rbac.authorization.k8s.io/v1/ClusterRoleBinding/admins-binding grants cluster-admin privileges via roleRef ClusterRole/cluster-admin.
  - Evidence: `role_ref="ClusterRole/cluster-admin"`, `subjects=["Group:platform-admins"]`
  - Recommendation: Replace cluster-admin or wildcard RBAC rules with least-privilege roles scoped to explicit API groups, resources, and verbs.
- **[MEDIUM] K8S_UNPINNED_IMAGE** `apps/v1/Deployment/prod/privileged-api` (STANDARD): Deployment apps/v1/Deployment/prod/privileged-api uses unpinned container image(s): api=ghcr.io/example/api:latest.
  - Evidence: `containers=["api=ghcr.io/example/api:latest"]`
  - Recommendation: Pin container images to an explicit immutable tag and/or @sha256: digest.
- **[MEDIUM] K8S_HPA_REPLICA_CONFLICT** `autoscaling/v2/HorizontalPodAutoscaler/prod/web-hpa` (STANDARD): HorizontalPodAutoscaler autoscaling/v2/HorizontalPodAutoscaler/prod/web-hpa targets apps/v1/Deployment/prod/web which explicitly sets spec.replicas=3.
  - Evidence: `replicas=3`, `target_address="apps/v1/Deployment/prod/web"`, `target_kind="Deployment"`, `target_name="web"`
  - Recommendation: Omit spec.replicas on HPA-managed Deployments/StatefulSets so horizontal autoscaling controls replica count.
- **[LOW] K8S_MISSING_RESOURCE_LIMITS** `apps/v1/Deployment/prod/privileged-api` (STANDARD): Deployment apps/v1/Deployment/prod/privileged-api has container(s) missing resource specifications: api(limits.cpu,limits.memory,requests).
  - Evidence: `missing=["api(limits.cpu,limits.memory,requests)"]`
  - Recommendation: Define explicit resources.requests and resources.limits (cpu and memory) for every container.
- **[LOW] K8S_DEFAULT_NAMESPACE** `v1/Service/default/legacy-svc` (NETWORK): Service v1/Service/default/legacy-svc omits metadata.namespace (defaults to "default").
  - Evidence: `namespace="default"`, `omitted=true`
  - Recommendation: Set an explicit non-default metadata.namespace on every namespaced manifest.

### Anomaly Glossary

- **K8S_PRIVILEGED_CONTAINER** *(Privileged Container or Host Namespace Access — `builtin`)*: A Pod or workload grants privileged container execution, hostNetwork/hostPID/hostIPC sharing, root privilege escalation, or dangerous Linux capabilities (SYS_ADMIN, NET_ADMIN, ALL).
- **K8S_CLUSTER_ADMIN_BINDING** *(Cluster-Admin or Wildcard RBAC Grant — `builtin`)*: A RoleBinding or ClusterRoleBinding binds subjects to cluster-admin, or a Role/ClusterRole grants wildcard (*) permissions on both verbs and resources.
- **K8S_HPA_REPLICA_CONFLICT** *(HPA Replica Count Conflict — `builtin`)*: A HorizontalPodAutoscaler targets a Deployment or StatefulSet in the same manifest set that explicitly sets spec.replicas, causing GitOps/apply drift and unexpected scaling resets.
- **K8S_UNPINNED_IMAGE** *(Unpinned Container Image — `builtin`)*: A container references an image with :latest or omits both an explicit version tag and an immutable @sha256: digest, risking non-reproducible rollouts.
- **K8S_DEFAULT_NAMESPACE** *(Default Namespace Resource Placement — `builtin`)*: A namespaced Kubernetes resource omits metadata.namespace or explicitly uses "default", weakening namespace isolation and risking accidental cross-environment deploys.
- **K8S_MISSING_RESOURCE_LIMITS** *(Missing Container Resource Limits or Requests — `builtin`)*: A container omits resources.limits.memory, resources.limits.cpu, or resources.requests, risking noisy-neighbor contention, OOM kills, or unreliable scheduling.

**Mode:** `snapshot`

## Inspected Resources (6)

- `rbac.authorization.k8s.io/v1/ClusterRoleBinding/admins-binding` (`SECURITY`) [`role_ref="ClusterRole/cluster-admin"`]
- `v1/Secret/prod/app-secrets` (`SECURITY`) [`data_keys=["api_token","db_password","webhook_secret"]`]
- `v1/Service/default/legacy-svc` (`NETWORK`) [`service_type="ClusterIP"`]
- `apps/v1/Deployment/prod/privileged-api` (`STANDARD`) [`images=["ghcr.io/example/api:latest"]`, `replicas=2`]
- `apps/v1/Deployment/prod/web` (`STANDARD`) [`images=["ghcr.io/example/web:v1.4.2"]`, `replicas=3`]
- `autoscaling/v2/HorizontalPodAutoscaler/prod/web-hpa` (`STANDARD`) [`scale_target="Deployment/web"`]
