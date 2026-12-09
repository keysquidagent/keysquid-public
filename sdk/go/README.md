# keysquid-go — Go SDK for Keysquid secrets

```go
import "github.com/keysquid/keysquid-go"
```

Talks to **your** Keysquid agent (which decrypts inside your network). Standard library only, Go 1.21+.

- Auth: universal, token, Kubernetes, AWS IAM (SigV4 built in), OIDC/JWT, and any other agent method via `CustomAuth`
- Automatic login + token refresh, re-login on 401, safe for concurrent use
- In-memory read cache with TTL, per-request timeouts, retries with exponential backoff + jitter (network errors, 429, 5xx)
- TLS verification always on; redirects are never followed (so the bearer token can't leak); `Secret` and
  `AWSCredentials` don't print their values with `%v`

## Example

```go
c, err := keysquid.NewClient(keysquid.Config{
	AgentURL: "https://keysquid-agent.keysquid.svc:8787",
	Auth:     keysquid.UniversalAuth{ClientID: os.Getenv("KEYSQUID_CLIENT_ID"), ClientSecret: os.Getenv("KEYSQUID_CLIENT_SECRET")},
	Project:  "backend",
	Env:      "prod",
})
if err != nil { log.Fatal(err) }

res, err := c.ListSecrets(ctx, keysquid.ListOptions{Scope: keysquid.Scope{Path: "/"}, Recursive: true})
db, err := c.GetSecret(ctx, "DATABASE_URL", keysquid.Scope{})
if keysquid.IsNotFound(err) { /* not set */ }
_, err = c.SetSecret(ctx, "FEATURE_FLAG", "on", "enable for launch", keysquid.Scope{})
keys, err := c.LoadIntoEnv(ctx, keysquid.ListOptions{}, false) // existing env vars win unless overwrite=true
```

`keysquid.NewClientFromEnv(keysquid.Config{})` reads `KEYSQUID_AGENT_URL`, `KEYSQUID_TOKEN` or `KEYSQUID_CLIENT_ID`/`KEYSQUID_CLIENT_SECRET`,
`KEYSQUID_PROJECT`, `KEYSQUID_ENV`, `KEYSQUID_PATH` (same as the CLI).

## Auth

```go
keysquid.TokenAuth{Token: "kwi_<uuid>.<secret>"}
keysquid.KubernetesAuth{ClientID: "…"}                     // re-reads the SA token file at every login
keysquid.AWSAuth{ClientID: "…", Region: "eu-west-1"}        // env → IRSA → ECS/Pod Identity → IMDSv2; signs sts:GetCallerIdentity
keysquid.OIDCAuth{ClientID: "…", JWTProvider: getJWT}       // Method: "jwt" | "gcp" | "azure" | "spiffe"
keysquid.CustomAuth{Method: "tls-cert", ClientID: "…", Payload: func(ctx context.Context) (map[string]any, error) { … }}
```

## Config

| Field | Default | |
| --- | --- | --- |
| `CacheTTL` / `DisableCache` | 60s / false | `SetSecret` and `ClearCache()` clear the cache. |
| `Timeout` | 30s | Per request; the `ctx` you pass also applies. |
| `MaxRetries` / `RetryBaseDelay` | 3 / 250ms | Negative `MaxRetries` disables retries. 4xx are never retried. |
| `HTTPClient` | `http.Client{}` | Use its `Transport` for a private CA (`tls.Config.RootCAs`). |
| `Logger` | `slog` warnings to stderr | Values and credentials are never logged. |

## Tests

```sh
cd sdk/go && go test -race ./...     # httptest mock agent
```
