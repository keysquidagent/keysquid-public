# keysquid — Python SDK for Keysquid secrets

Read and write secrets through **your** Keysquid agent (it decrypts inside your network; this SDK only talks to it).

- Standard library only (`urllib`, `ssl`, `hmac`, `hashlib`, `json`), Python 3.9+
- Auth: universal, token, Kubernetes, AWS IAM (SigV4 built in), OIDC/JWT, and any other agent method
- Automatic login + token refresh, re-login on 401, thread-safe
- In-memory read cache with TTL, timeouts, retries with exponential backoff + jitter (network errors, 429, 5xx)
- TLS verification always on (`ca_file=` for a private CA); redirects are refused so the bearer token can't leak

## Install

```sh
pip install keysquid          # or: pip install ./sdk/python
```

## Quick start

```python
from keysquid import KeysquidClient, UniversalAuth

keysquid = KeysquidClient(
    UniversalAuth(client_id="…", client_secret="…"),
    agent_url="https://keysquid-agent.keysquid.svc:8787",
    project="backend",
    env="prod",
)

res = keysquid.list_secrets(path="/", recursive=False)       # ListResult(secrets=[Secret(key, value, path)], warnings=[…])
db = keysquid.get_secret("DATABASE_URL").value
keysquid.set_secret("FEATURE_FLAG", "on", comment="enable for launch")
keysquid.load_into_env()                                      # existing os.environ keys win unless overwrite=True
```

`KeysquidClient.from_env()` uses the CLI's variables: `KEYSQUID_AGENT_URL`, `KEYSQUID_TOKEN` or
`KEYSQUID_CLIENT_ID`/`KEYSQUID_CLIENT_SECRET`, plus optional `KEYSQUID_PROJECT`, `KEYSQUID_ENV`, `KEYSQUID_PATH`.

## Authentication

```python
from keysquid import TokenAuth, KubernetesAuth, AwsAuth, OidcAuth, CustomAuth

TokenAuth("kwi_<uuid>.<secret>")
KubernetesAuth(client_id="…")                       # reads /var/run/secrets/kubernetes.io/serviceaccount/token at every login
AwsAuth(client_id="…", region="eu-west-1")          # env → IRSA → ECS/Pod Identity → IMDSv2 credentials; signs sts:GetCallerIdentity
OidcAuth(client_id="…", jwt_provider=get_jwt)       # method="jwt" | "gcp" | "azure" | "spiffe" for other JWT methods
CustomAuth(method="tls-cert", client_id="…", payload={"clientCertificate": pem})
```

With AWS auth your AWS keys never leave the process: only the signed request is sent, and the agent replays it
to STS to learn who you are.

## Options

| Argument | Default | |
| --- | --- | --- |
| `agent_url` | `KEYSQUID_AGENT_URL` | Plain `http://` to a non-loopback host logs a warning (`KEYSQUID_ALLOW_HTTP=1` silences it). |
| `project`, `env`, `path` | `KEYSQUID_PROJECT`, `KEYSQUID_ENV`, `KEYSQUID_PATH` or `/` | Defaults; each call can override. |
| `cache_ttl_seconds` | `60` | `0` disables. `set_secret()` and `clear_cache()` clear it. |
| `timeout` | `30` | Seconds per request. |
| `max_retries` / `retry_base_delay` | `3` / `0.25` | Backoff is capped at 10s. 4xx are never retried. |
| `ca_file` | system roots | PEM bundle for a private CA. |

Logging uses the `keysquid` logger; secret values and credentials are never logged, and `repr()` of auth objects and
`Secret` hides them.

## Errors

`KeysquidError` (`.status` is the HTTP status, 0 for network/timeout) and `KeysquidAuthError` for refused logins.

```python
try:
    keysquid.get_secret("MAYBE")
except KeysquidError as e:
    if e.status != 404:
        raise
```

## Tests

```sh
cd sdk/python && python3 -m unittest -v     # runs against a local http.server mock agent
```
