# terraform-provider-keysquid

Terraform provider for Keysquid's secrets manager, built on the
[terraform-plugin-framework](https://github.com/hashicorp/terraform-plugin-framework). It talks to **your Keysquid
agent** (which decrypts inside your network) using the Go SDK in `../sdk/go`.

| | |
| --- | --- |
| `data "keysquid_secrets"` | All secrets in a folder as a sensitive `map(string)`. |
| `resource "keysquid_secret"` | Sets one secret (create and update are the same `PUT`, i.e. a "set"). |

## Provider

```hcl
provider "keysquid" {
  agent_url     = "https://keysquid-agent.internal:8787"   # or KEYSQUID_AGENT_URL
  client_id     = var.keysquid_client_id                   # or KEYSQUID_CLIENT_ID     (universal auth)
  client_secret = var.keysquid_client_secret               # or KEYSQUID_CLIENT_SECRET
  # token       = var.keysquid_token                       # or KEYSQUID_TOKEN         (token auth)
}
```

TLS certificates are always verified (use the system trust store / `SSL_CERT_FILE` for a private CA). The read
cache is disabled so every refresh sees the agent's current values; transient errors are retried with backoff.

## `keysquid_secrets` data source

```hcl
data "keysquid_secrets" "backend" {
  project         = "backend"
  env             = "prod"
  path            = "/"        # default
  recursive       = false      # default; with true the folder closest to `path` wins on duplicate keys
  expand          = true       # default: resolve ${REFERENCES}
  include_imports = true       # default
}

output "db_url" {
  value     = data.keysquid_secrets.backend.secrets["DATABASE_URL"]
  sensitive = true
}
```

## `keysquid_secret` resource

```hcl
resource "keysquid_secret" "flag" {
  project = "backend"
  env     = "prod"
  path    = "/"            # default
  key     = "FEATURE_FLAG"
  value   = "on"           # sensitive, stored in state
  comment = "managed by terraform"
}

# Terraform 1.11+: write-only. The value is sent to the agent but never stored in plan or state.
resource "keysquid_secret" "db_password" {
  project          = "backend"
  env              = "prod"
  path             = "/db"
  key              = "PASSWORD"
  value_wo         = random_password.db.result
  value_wo_version = 1     # bump to push a new value
}
```

Semantics:

- **Create / update** = `PUT /v1/secrets/<KEY>` (upsert). `version` is the version the agent assigned.
- **Read** compares the folder's own value (unexpanded, without imports) with `value`, so changes made in Keysquid
  outside Terraform show up as drift and are reverted on apply. In `value_wo` mode only existence is checked.
  If the secret disappears, the resource is removed from state and re-created on the next apply.
- **Destroy does not delete anything in Keysquid.** The agent's API has no delete endpoint, so destroy (and replacement
  after changing `project`, `env`, `path` or `key`) only removes the resource from state and prints a warning.
  Delete the secret in the Keysquid dashboard if you no longer need it.
- **Import**: `terraform import keysquid_secret.x <project>/<env>[/<path>]/<KEY>`, e.g. `backend/prod/db/PASSWORD`.

## Parity with Infisical's provider

| Infisical | Keysquid |
| --- | --- |
| `data "infisical_secrets"` (`workspace_id`, `env_slug`, `folder_path`) | `data "keysquid_secrets"` (`project`, `env`, `path`) |
| `resource "infisical_secret"` (`name`, `value`, `value_wo`) | `resource "keysquid_secret"` (`key`, `value`, `value_wo`) |
| `auth { universal { client_id, client_secret } }` | `client_id`, `client_secret` (or `token`) |
| delete on destroy | not supported by the agent API (state-only removal, documented above) |

## Development

```sh
cd terraform
go build ./...
go test ./...      # acceptance tests run real Terraform (downloaded by terraform-plugin-testing) against an httptest mock agent
```

`go.mod` uses `replace github.com/keysquid/keysquid-go => ../sdk/go`; remove it once the SDK is published.
Requires Go 1.25+ (terraform-plugin-framework v1.19).
