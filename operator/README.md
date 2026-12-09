# keysquid-operator

A Kubernetes operator that keeps Kubernetes Secrets in sync with Keysquid. It reads from **your Keysquid agent** (which
decrypts inside your network), writes a Secret, and rolls Deployments/StatefulSets/DaemonSets when the values
change. It is the Keysquid equivalent of Infisical's `InfisicalSecret` operator.

Written in TypeScript with zero runtime dependencies: it talks to the Kubernetes API directly with the pod's
service-account token, trusting only the cluster CA. It ships as one bundled file in a distroless, non-root image.

## Install

```sh
kubectl apply -f operator/crd.yaml -f operator/rbac.yaml -f operator/deployment.yaml
# or: helm install keysquid-operator deploy/helm/keysquid-operator -n keysquid --create-namespace
```

## Use

```yaml
apiVersion: secrets.keysquid.com/v1alpha1
kind: KeysquidSecret
metadata:
  name: api
  namespace: team-a
spec:
  agentUrl: https://keysquid-agent.keysquid.svc:8787
  project: backend
  env: prod
  path: /
  recursive: false
  resyncSeconds: 60
  auth:
    kubernetes:
      clientId: 6f1c0e0a-…            # a Keysquid machine identity using Kubernetes auth
      serviceAccountName: api         # optional, default "default" (in THIS namespace)
  managedSecret:
    name: api-secrets
    type: Opaque
    creationPolicy: Owner             # Owner: deleted with this resource. Orphan: left behind.
  template:                           # optional
    includeAllSecrets: true
    data:
      DATABASE_DSN: "postgres://{{ DB_USER }}:{{ DB_PASSWORD }}@db:5432/app"
  rolloutRestart:
    - { kind: Deployment, name: api }
    - { kind: StatefulSet, name: worker }
```

Universal auth instead of Kubernetes auth (a Secret in the same namespace with keys `clientId` and `clientSecret`):

```yaml
  auth:
    universal:
      credentialsRef: { secretName: keysquid-credentials }
```

```sh
kubectl get keysquidsecrets -A
NAMESPACE  NAME  PROJECT  ENV   SECRET       READY  REASON     LAST SYNC
team-a     api   backend  prod  api-secrets  True   Unchanged  12s
```

## What it does

1. **List + watch** `KeysquidSecret`s (watch resumes from the list's `resourceVersion`, uses bookmarks, and re-lists on
   `410 Gone`). A reconcile runs when an object appears or its `metadata.generation` changes (status-only updates
   don't trigger one), and again every `resyncSeconds` (±10% jitter). Failures retry after at most 30s; spec errors
   after `max(resyncSeconds, 60)`.
2. **Logs in to the agent** and fetches `project/env/path` (optionally recursive). Access tokens are cached per
   resource and refreshed automatically.
3. **Writes the Secret** with `app.kubernetes.io/managed-by: keysquid-operator`, a `secrets.keysquid.com/owner` annotation
   and (with `creationPolicy: Owner`) an `ownerReference`, so the garbage collector removes it with the CR. Updates
   use the `resourceVersion` it read (optimistic concurrency); only changed Secrets are written.
4. **Rolls workloads** when values change (not on first creation) by setting
   `spec.template.metadata.annotations["secrets.keysquid.com/restartedAt"]`, the same mechanism as `kubectl rollout restart`.
5. **Reports status**: `observedGeneration`, `lastSyncTime`, `lastChangeTime`, `lastRolloutRestartTime`,
   `syncedKeys`, and conditions `Ready` (reasons `Created`, `Updated`, `Unchanged`, `InvalidSpec`,
   `CrossNamespaceDenied`, `CredentialsNotFound`, `CredentialsInvalid`, `AuthFailed`, `AgentError`, `TemplateError`,
   `SecretConflict`, `KubernetesError`) and `RolloutRestarted`.

Templates accept `{{ KEY }}`, `{{ .KEY }}` and `{{ .KEY.Value }}`. A reference to a key that doesn't exist fails the
sync instead of writing an empty credential. With `template.data` set, `includeAllSecrets` defaults to `false`.

## Security model

- **Namespaces are the tenancy boundary.** `credentialsRef` and `managedSecret` must be in the CR's own namespace,
  and `rolloutRestart` targets that namespace. Cross-namespace use needs `KEYSQUID_OPERATOR_ALLOW_CROSS_NAMESPACE=true`
  (and `creationPolicy: Orphan` for a Secret in another namespace, since owner references can't cross namespaces).
- **Kubernetes auth never uses the operator's own identity.** The operator mints a 10-minute token with the
  TokenRequest API for `serviceAccountName` **in the CR's namespace**, with audience `keysquid` (configurable, never the
  API server's). So someone who can create a `KeysquidSecret` in `team-a` can only act as `team-a`'s service accounts,
  and the token can't be replayed against the Kubernetes API. Configure the identity's Kubernetes auth in Keysquid with
  `allowedNamespaces`, `allowedNames` and `allowedAudience: keysquid`.
- **It won't take over existing Secrets.** If a Secret with the target name exists without this CR's owner
  annotation, the sync fails with `SecretConflict` and nothing is overwritten.
- **Least-privilege RBAC** (`rbac.yaml`): Secrets `get/create/update` by name only (no `list`/`watch`, so it can't
  enumerate Secrets; no `delete`), `serviceaccounts/token create`, workloads `patch`, CRs `get/list/watch` and
  `status` `get/patch`. With `watchNamespaces` the Helm chart renders namespaced Roles instead of a ClusterRole.
- **Pin agents** with `KEYSQUID_OPERATOR_ALLOWED_AGENT_URLS` so CRs can only talk to your agent(s).
- Values and credentials are never logged or written to status. The container runs as uid 65532 on a read-only root
  filesystem with all capabilities dropped.
- Trust a private CA for the agent with `NODE_EXTRA_CA_CERTS`. TLS verification can't be turned off.

## Configuration (environment)

| Variable | Default | |
| --- | --- | --- |
| `KEYSQUID_OPERATOR_WATCH_NAMESPACES` | all | Comma-separated. |
| `KEYSQUID_OPERATOR_TOKEN_AUDIENCE` | `keysquid` | Audience of minted SA tokens. |
| `KEYSQUID_OPERATOR_TOKEN_TTL_SECONDS` | `600` | Minimum 600 (Kubernetes' floor). |
| `KEYSQUID_OPERATOR_ALLOW_CROSS_NAMESPACE` | `false` | |
| `KEYSQUID_OPERATOR_ALLOWED_AGENT_URLS` | any | Comma-separated URL prefixes. |
| `KEYSQUID_OPERATOR_DEFAULT_RESYNC_SECONDS` | `60` | When `resyncSeconds` is unset. |
| `KEYSQUID_OPERATOR_CONCURRENCY` | `4` | Parallel reconciles. |
| `KEYSQUID_OPERATOR_HEALTH_PORT` | `8081` | `/healthz`, `/readyz` (ready after the first list). |
| `KEYSQUID_OPERATOR_LOG_LEVEL` | `info` | JSON logs. |

## Limitations

- Single replica (no leader election); the Deployment uses `strategy: Recreate`.
- The agent API can't delete secrets, so keys removed in Keysquid are removed from the Kubernetes Secret on the next sync
  (the Secret mirrors Keysquid), but nothing is ever deleted in Keysquid.

## Development

```sh
npx vitest run --root operator       # reconcile + controller tests (in-memory fake Kubernetes API, fake agent)
node operator/build.mjs              # dist/keysquid-operator.mjs
docker build -f operator/Dockerfile -t keysquid-operator .   # from the repository root
```
