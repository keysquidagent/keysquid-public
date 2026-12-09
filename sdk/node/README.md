# @keysquid/sdk — Node.js SDK for Keysquid secrets

Read and write secrets through **your** Keysquid agent. The agent runs in your network, decrypts there, and
never sends a plaintext value to Keysquid's cloud; this SDK talks only to the agent.

- Zero runtime dependencies, ESM + CommonJS, TypeScript types included (Node 18.17+)
- Auth: universal (client ID + secret), token, Kubernetes, AWS IAM (SigV4, built in), OIDC/JWT, and any other method the agent supports
- Automatic login and token refresh, re-login on 401
- In-memory read cache with a TTL, request timeouts, retries with exponential backoff and jitter for network errors, 429 and 5xx

## Install

```sh
npm install @keysquid/sdk
```

## Quick start

```ts
import { KeysquidClient } from "@keysquid/sdk";

const keysquid = new KeysquidClient({
  agentUrl: "https://keysquid-agent.keysquid.svc:8787",
  auth: { universal: { clientId: process.env.KEYSQUID_CLIENT_ID!, clientSecret: process.env.KEYSQUID_CLIENT_SECRET! } },
  project: "backend",
  env: "prod",
});

const { secrets, warnings } = await keysquid.listSecrets({ path: "/", recursive: false });
const db = await keysquid.getSecret({ key: "DATABASE_URL" });
await keysquid.setSecret({ key: "FEATURE_FLAG", value: "on", comment: "enable for launch" });

// Put everything into process.env (existing variables win unless overwrite: true)
await keysquid.loadIntoEnv({ path: "/" });
```

`KeysquidClient.fromEnv()` builds a client from the same variables as the `keysquid` CLI:
`KEYSQUID_AGENT_URL`, `KEYSQUID_TOKEN` or `KEYSQUID_CLIENT_ID` + `KEYSQUID_CLIENT_SECRET`, and optionally `KEYSQUID_PROJECT`, `KEYSQUID_ENV`, `KEYSQUID_PATH`.

## Authentication

| Method | `auth` option | Notes |
| --- | --- | --- |
| Universal | `{ universal: { clientId, clientSecret } }` | |
| Token | `{ token: "kwi_<uuid>.<secret>" }` | |
| Kubernetes | `{ kubernetes: { clientId, tokenPath? } }` | Reads the service-account token (default `/var/run/secrets/kubernetes.io/serviceaccount/token`) at **every** login, so rotated projected tokens just work. `jwt` / `jwtProvider` are also accepted. |
| AWS IAM | `{ aws: { clientId, region?, credentials? } }` | Signs `sts:GetCallerIdentity` with SigV4 (implemented with `node:crypto`). The agent replays it to STS; your AWS keys never leave the process. Credentials come from env vars, IRSA web identity, ECS/EKS Pod Identity, or EC2 IMDSv2. Region: option, `AWS_REGION`, `AWS_DEFAULT_REGION`, else `us-east-1`. |
| OIDC / JWT | `{ oidc: { clientId, jwt } }` or `{ oidc: { clientId, jwtProvider: async () => jwt } }` | `method: "jwt" \| "gcp" \| "azure" \| "spiffe"` selects a different JWT-based agent method (default `"oidc"`). |
| Anything else | `{ custom: { method: "tls-cert", clientId, payload } }` | Payload is sent as-is (see the agent docs for `tls-cert`, `oci`, `alicloud`, `ldap`). |

GitHub Actions OIDC example:

```ts
const keysquid = new KeysquidClient({
  agentUrl: process.env.KEYSQUID_AGENT_URL,
  auth: {
    oidc: {
      clientId: "6f1c…",
      jwtProvider: async () => {
        const r = await fetch(`${process.env.ACTIONS_ID_TOKEN_REQUEST_URL}&audience=keysquid`, {
          headers: { authorization: `Bearer ${process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN}` },
        });
        return ((await r.json()) as { value: string }).value;
      },
    },
  },
});
```

## Options

| Option | Default | |
| --- | --- | --- |
| `agentUrl` | `KEYSQUID_AGENT_URL` | `http://` to a non-loopback host prints a warning (set `KEYSQUID_ALLOW_HTTP=1` to silence). TLS certificates are always verified; to trust a private CA set `NODE_EXTRA_CA_CERTS`. |
| `project`, `env`, `path` | `KEYSQUID_PROJECT`, `KEYSQUID_ENV`, `KEYSQUID_PATH` or `/` | Defaults for every call; each call can override. |
| `cacheTtlSeconds` | `60` | `0` disables the read cache. `setSecret` clears it; `clearCache()` too. |
| `timeoutMs` | `30000` | Per HTTP request. |
| `maxRetries` | `3` | Network errors, timeouts, 429, 5xx. 4xx errors are never retried. |
| `retryBaseDelayMs` | `250` | Exponential backoff with jitter, capped at 10s. |
| `fetch` | global `fetch` | Inject your own (proxies, tests). |
| `logger` | warnings to stderr | `{ debug?, warn? }`. The SDK never logs secret values or credentials. |

## Errors

All failures throw `KeysquidError` (`status` is the agent's HTTP status, `0` for network errors/timeouts).
Login failures throw `KeysquidAuthError`. A missing secret is `KeysquidError` with `status === 404`.

```ts
try {
  await keysquid.getSecret({ key: "MAYBE" });
} catch (e) {
  if (e instanceof KeysquidError && e.status === 404) { /* not set */ } else throw e;
}
```

## Parity with Infisical's Node SDK

| Infisical | Keysquid |
| --- | --- |
| `client.auth().universalAuth.login({ clientId, clientSecret })` | `auth: { universal: { clientId, clientSecret } }` (login is automatic) |
| `secrets().listSecrets({ projectId, environment, secretPath, recursive, expandSecretReferences, includeImports })` | `listSecrets({ project, env, path, recursive, expand, includeImports })` |
| `secrets().getSecret({ secretName, … })` | `getSecret({ key, … })` |
| `secrets().createSecret` / `updateSecret` | `setSecret` (upsert) |
| `secrets().deleteSecret` | not exposed by the agent API |

## Development

```sh
npx vitest run --root sdk/node   # tests (mocked fetch)
node sdk/node/build.mjs          # dist/index.mjs, dist/index.cjs, .d.ts
```
