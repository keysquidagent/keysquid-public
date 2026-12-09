# keysquid-agent Helm chart

Runs the Keysquid agent: the component in **your** cluster that holds the private key, rotates credentials and serves
the secrets API to apps, the `keysquid` CLI, the SDKs and the operator. It mirrors the hardened manifest in
`deploy/agent/kubernetes.yaml`.

```sh
kubectl -n keysquid create secret generic keysquid-agent --from-literal=KEYSQUID_AGENT_TOKEN=kwa_...   # better: External Secrets
helm install keysquid-agent deploy/helm/keysquid-agent -n keysquid \
  --set existingSecret=keysquid-agent \
  --set image.digest=sha256:<verified digest> \
  --set keyWrap=aws-kms:alias/keysquid-agent \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/keysquid-agent-kms \
  --set approvers='{kwk1...}' \
  --set api.tlsSecret=keysquid-agent-tls
```

## What you get

- **StatefulSet, 1 replica**, with a PVC for `/data` (`persistence.*`, or `existingClaim`).
- **Security context** as in `deploy/agent/kubernetes.yaml`: non-root uid 65532, read-only root filesystem, all
  capabilities dropped, no privilege escalation, `RuntimeDefault` seccomp, in-memory `/tmp`, no service-account token
  mounted (workload identity webhooks mount their own projected token).
- **ClusterIP Service only** for the secrets API (`api.service.type` anything else fails the install), plus a
  headless Service for the StatefulSet.
- **NetworkPolicy** (on by default): API ingress only from `networkPolicy.ingressFrom` (default: pods labelled
  `keysquid-client: "true"` in the release namespace), egress only to DNS and TCP 443. Add a `namespaceSelector` peer to
  admit apps or the operator from other namespaces.
- **Workload identity** for KMS key wrapping via `serviceAccount.annotations` (IRSA `eks.amazonaws.com/role-arn`,
  GKE `iam.gke.io/gcp-service-account`, Azure `azure.workload.identity/client-id` + `podLabels`).

## Values

| Key | Default | Description |
| --- | --- | --- |
| `image.repository` / `tag` / `digest` | `ghcr.io/keysquidagent/agent` / appVersion / `""` | `digest` (`sha256:…`) wins over `tag`. Verify with cosign first. |
| `existingSecret` | **required** | Secret loaded with `envFrom`; must contain `KEYSQUID_AGENT_TOKEN`. |
| `controlPlaneUrl` | `https://keysquid.com` | `KEYSQUID_URL`. |
| `keyWrap` | `""` | `KEYSQUID_KEY_WRAP`: `aws-kms:` / `gcp-kms:` / `azure-kv:` / `vault-transit:`. Without it the key is plaintext on the PVC. |
| `approvers` | `[]` | `KEYSQUID_APPROVERS` passkeys. |
| `allowlist` | `[]` | `KEYSQUID_ALLOW` write destinations. |
| `circuitBreaker.{maxCreatesPerHour,maxRevokesPerHour,maxWritesPerHour,cooldownMinutes}` | agent defaults | |
| `api.enabled` / `port` | `true` / `8787` | Secrets API + key gateway listener. |
| `api.tlsSecret` | `""` | `kubernetes.io/tls` Secret; serves HTTPS. |
| `api.trustProxy` | `false` | Trust `X-Forwarded-For`. |
| `gatewayConfigSecret` | `""` | Secret with `gateway.json` (key gateway routes). |
| `serviceAccount.create` / `name` / `annotations` | `true` / generated / `{}` | |
| `serviceAccount.automountServiceAccountToken` | `false` | |
| `persistence.enabled` / `existingClaim` / `storageClass` / `size` | `true` / `""` / `""` / `64Mi` | |
| `networkPolicy.enabled` | `true` | |
| `networkPolicy.ingressFrom` | `keysquid-client: "true"` pods | List of NetworkPolicyPeer for the API port. |
| `networkPolicy.egress.{dns,dnsTo,https,httpsTo,extra}` | DNS + 443 anywhere | Narrow with peers. |
| `podSecurityContext`, `securityContext`, `resources`, `nodeSelector`, `tolerations`, `affinity`, `priorityClassName`, `podLabels`, `podAnnotations`, `extraEnv`, `imagePullSecrets` | | |

Apps reach the API at `http(s)://<release>-keysquid-agent.<namespace>.svc:8787` and need the `keysquid-client: "true"` label
(or a matching `ingressFrom` peer).
