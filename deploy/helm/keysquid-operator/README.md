# keysquid-operator Helm chart

Installs the `KeysquidSecret` CRD and the operator that syncs Keysquid secrets into Kubernetes Secrets (see
`operator/README.md` for the resource and security model).

```sh
helm install keysquid-operator deploy/helm/keysquid-operator -n keysquid --create-namespace \
  --set image.digest=sha256:<verified digest> \
  --set config.allowedAgentUrls='{https://keysquid-agent.keysquid.svc:8787}'
```

The CRD ships in `crds/` (installed on first install, never deleted by Helm). It is a copy of `operator/crd.yaml`;
keep the two in sync.

## Values

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` / `tag` / `digest` | `ghcr.io/keysquid/operator` / appVersion / `""` | `digest` wins over `tag`. |
| `watchNamespaces` | `[]` | Empty: cluster-wide with a ClusterRole. Set: one Role + RoleBinding per namespace, nothing cluster-wide. |
| `config.tokenAudience` | `keysquid` | Audience of minted SA tokens; match it in the identity's `allowedAudience`. |
| `config.tokenTtlSeconds` | `600` | |
| `config.allowCrossNamespace` | `false` | Allow credentials / managed Secrets outside the CR's namespace (weakens isolation). |
| `config.allowedAgentUrls` | `[]` | URL prefixes `spec.agentUrl` must match. Recommended. |
| `config.defaultResyncSeconds` / `concurrency` / `logLevel` | `60` / `4` / `info` | |
| `agentCaConfigMap` | `""` | ConfigMap with `ca.crt` for an agent on a private CA (`NODE_EXTRA_CA_CERTS`). |
| `rbac.create` | `true` | Least-privilege rules: CRs get/list/watch, status get/patch, Secrets get/create/update (no list, no delete), `serviceaccounts/token` create, workloads patch. |
| `rbac.aggregateToDefaultRoles` | `true` | Lets namespace `admin`/`edit` manage KeysquidSecrets and `view` read them. |
| `serviceAccount.*` | | |
| `podLabels` | `keysquid-client: "true"` | Admitted by the agent chart's default NetworkPolicy when in the same namespace. |
| `networkPolicy.enabled` | `false` | Egress to DNS, the API server (`apiServerPorts`) and the agent (`agentTo`, `agentPort`); no ingress. |
| `podSecurityContext`, `securityContext`, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `healthPort` | | Non-root 65532, read-only root FS, all capabilities dropped. |

One replica with `strategy: Recreate` (no leader election).
