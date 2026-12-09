# Running the Keysquid agent

The agent holds the only key that can open your secrets. Wherever it runs, it
needs outbound HTTPS to Keysquid and **a small persistent volume at `/data`**:
the private key (and, with a setup code, its token) is kept there. Without the
volume the agent makes a new key on every restart and refuses to start with
"Fingerprint mismatch".

## Setup codes, not tokens

Keysquid's Smart setup (`/onboarding`) gives you a **single-use setup code**
(`kwe_…`, valid for 15 minutes). Put it in `KEYSQUID_ENROLL`. On first start the
agent swaps it once for its long-lived token and stores that at
`/data/agent.token` (mode 0600). The token itself never appears in a URL or a
deploy form. `KEYSQUID_AGENT_TOKEN` still works for manual setups.

| Host | How |
| --- | --- |
| Railway | The one-click template in Keysquid's setup, or `deploy/railway/`. |
| Render | `render.yaml` at the repo root. Needs a paid instance for the disk. |
| Koyeb | Deploy URL with the image prefilled; paste the code into KEYSQUID_ENROLL (no code in the URL). Add a 1 GB volume at `/data` before deploying. |
| Fly.io | `fly launch --image ghcr.io/keysquidagent/agent:0.5.1 --secret KEYSQUID_ENROLL=… --volume data:/data`, or `deploy/fly/fly.toml`. |
| Docker | `docker run … -e KEYSQUID_ENROLL=… -v keysquid-agent:/data ghcr.io/keysquidagent/agent:0.5.1` (or `docker-compose.yml` here). |
| Kubernetes | `kubernetes.yaml` here or the Helm chart in `deploy/helm/keysquid-agent`, with a PVC at `/data`. |

Heroku is not offered: dynos have no persistent disk.

The image runs as an unprivileged user (uid 65532). If your host mounts volumes
owned by root, make `/data` writable for that user.

After it starts, the agent prints its fingerprint. Compare it with the one
Keysquid shows and confirm: from then on everything is sealed to that agent.

## Databases on a private network

By default the agent only connects to databases on public addresses, and it
verifies their TLS certificates. A database on your own private network (for
example Railway's `*.railway.internal`, or a `10.x` address) is refused unless
you allow it on the agent itself:

```
KEYSQUID_ALLOW_PRIVATE_DB_HOSTS=railway.internal,10.0.0.0/8
```

Domain suffixes and CIDR ranges, comma separated. Only hosts that pass this
list may use the PostgreSQL connection's "TLS: Off" setting, and "Automatic"
means "off" only for an allowed `*.railway.internal`. Keysquid's servers can't
turn this on for you. Set it only on an agent that runs next to your own
databases, never on a shared or hosted agent.
