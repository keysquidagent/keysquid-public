<p align="center">
  <a href="https://keysquid.com"><img src="assets/readme/hero.png" alt="Keysquid: your API keys, rotated on autopilot" width="100%"></a>
</p>

<p align="center">
  <a href="https://keysquid.com"><b>keysquid.com</b></a> ·
  <a href="https://keysquid.com/security">Security model</a> ·
  <a href="https://keysquid.com/docs">Docs</a> ·
  <a href="https://keysquid.com/rotate">Rotation guides</a>
</p>

# Keysquid

Keysquid manages, rotates and revokes API keys and passwords without being able to read them. Every secret is sealed in your browser to an **agent that runs in your own infrastructure**, and only that agent can open it. Keysquid's servers store and sync ciphertext.

This repository holds everything that runs on your side, so you can read exactly what touches your secrets:

| Folder | What it is |
| --- | --- |
| [`agent/`](agent/) | The agent: holds the only key that can open your secrets; mints, verifies, writes and revokes keys; checks passkey approvals; runs Agent Vault and privileged-access sessions |
| [`src/`](src/) | The code the agent, CLI and MCP server share: encryption, provider and platform integrations, rotation engine, PKI, KMS, dynamic secrets |
| [`cli/`](cli/) | The `keysquid` CLI: run commands with secrets, scan for leaked keys, review code, check packages, check a cloud account, Agent Vault |
| [`mcp/`](mcp/) | The MCP server: lets Claude, ChatGPT, Cursor and other AI tools work with your keys without ever seeing a value |
| [`extension/`](extension/) | The browser extension for the password manager, for Chrome, Edge, Brave and Firefox |
| [`sdk/`](sdk/) | SDKs for Node.js, Python and Go |
| [`operator/`](operator/) | Kubernetes operator: syncs secrets into Kubernetes Secrets |
| [`terraform/`](terraform/) | Terraform provider |
| [`deploy/`](deploy/) | Deploy templates for Docker, Railway, Render, Fly.io and Kubernetes (Helm) |
| [`recover/`](recover/) | Offline recovery tool: opens a backup with your recovery kit, without Keysquid |
| [`actions/`](actions/) | GitHub Actions: [Squidbot](actions/review/) reviews every pull request, the [package check](actions/packages/) finds unsafe packages and prepares the fix, the [secret scan](actions/scan/) fails a build when a secret is committed. Squidbot and the package check run [`actions/lib/keysquid.mjs`](actions/lib/keysquid.mjs): the CLI from this repository, in one file |

---

## How it works

<img src="assets/readme/how.png" alt="Your secrets are opened only by your agent" width="100%">

- The browser seals every credential and secret value to your workspace's agent before it leaves the page. The agent makes its own key pair; only the public half ever leaves it.
- Keysquid stores ciphertext, schedules, status and the audit log. It holds no key that can open your secrets, and there is no hosted decryption mode.
- The agent only makes outbound HTTPS connections. It needs no inbound port.
- Protections live in the agent's own environment, so Keysquid can't switch them off: passkey approvals (`KEYSQUID_APPROVERS`), a KMS-wrapped private key (`KEYSQUID_KEY_WRAP`), a destination allowlist (`KEYSQUID_ALLOW`) and a circuit breaker.

## Every rotation

1. **Mint** a new key at the provider and seal it straight away, so a crash can't leave a live key untracked.
2. **Verify** that it authenticates (with retries while it propagates).
3. **Write** only the mapped variables on each platform, never a replace-all call.
4. **Redeploy** each target once.
5. **Roll back** if any platform refuses: previous values restored, new key revoked.
6. **Revoke** the old key after the grace period (10 minutes by default) and delete its ciphertext.

38 providers are supported (OpenAI, Gemini, OpenRouter, AWS IAM, Cloudflare, GitHub, Postgres, MySQL, MongoDB, Twilio, SendGrid and more), 36 of them fully automatic; Stripe and Anthropic are assisted because their APIs don't allow automatic rotation. Keys can be written to 51 platforms, including Vercel, Railway, Render, Netlify, AWS, GCP, Azure, GitHub, GitLab and Kubernetes. The code is in [`src/integrations/`](src/integrations/) and [`src/engine/rotate.ts`](src/engine/rotate.ts).

## Passkey approvals

<img src="assets/readme/approvals.png" alt="Nothing changes without your passkey" width="100%">

With approvers pinned in the agent's environment, every new connection, key and write target must carry a passkey signature from one of them. The agent verifies each signature itself ([`agent/approvals.ts`](agent/approvals.ts)), so a compromised Keysquid account or server can't approve a change for you.

## AI tools, without the values

<img src="assets/readme/ai.png" alt="Your AI works with keys. It never sees them." width="100%">

The MCP server gives AI tools key names, health and where each key is used. No tool returns a secret value. Read tools run freely; `rotate`, `kill` and `delete` only create a request that you approve with a passkey. See [`mcp/README.md`](mcp/README.md).

```bash
claude mcp add keysquid \
  -e KEYSQUID_AGENT_URL=http://keysquid-agent:8787 \
  -e KEYSQUID_CLIENT_ID=… -e KEYSQUID_CLIENT_SECRET=… \
  -- npx -y keysquid-mcp
```

## Passwords

<img src="assets/readme/passwords.png" alt="Team password manager, post-quantum" width="100%">

The team password manager encrypts logins, cards, notes, SSH keys and one-time codes in the browser. Vault keys are protected with hybrid X25519 + ML-KEM-768. The cryptography is in [`src/lib/passwords/`](src/lib/passwords/) and [`src/lib/crypto/`](src/lib/crypto/); the browser extension is in [`extension/`](extension/).

---

## Run the agent

Create a workspace at [keysquid.com](https://keysquid.com); setup gives you a single-use setup code (`kwe_…`). The agent needs outbound HTTPS and a small persistent volume at `/data`.

```bash
docker run -d --name keysquid-agent --restart unless-stopped \
  -e KEYSQUID_ENROLL=kwe_… \
  -v keysquid-agent:/data \
  ghcr.io/keysquidagent/agent:0.5.1
```

Railway, Render, Fly.io, Koyeb and Kubernetes (Helm): see [`deploy/agent/README.md`](deploy/agent/README.md).

Release images are built by an automated workflow, signed with Sigstore cosign (keyless) and published with SLSA provenance and an SBOM. Verify before you pin a digest:

```bash
cosign verify ghcr.io/keysquidagent/agent:0.5.1 \
  --certificate-identity-regexp '^https://github.com/keysquidagent/keysquid/.github/workflows/agent-release.yml@refs/tags/agent-v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

## Build and test

Node.js 20 or later.

```bash
npm install
npm run typecheck
npm test                 # unit tests for the agent, CLI, MCP server and shared code
npm run build:agent      # dist/agent/keysquid-agent.mjs
npm run build:cli        # dist/cli/keysquid.mjs
npm run build:mcp        # dist/mcp/keysquid-mcp.mjs
npm run build:extension  # extension/chrome/dist
```

The SDKs, the operator and the Terraform provider build and test on their own; see the README in each folder.

## Honest limitations

- On most platforms each rotation triggers a redeploy, so pick each key's interval (1 hour to 30 days) with that in mind.
- Rotation protects against copied credentials. Someone with live access to a platform can read the new value too.
- Someone with live root on the agent's host can use what the agent can use. Run it on its own locked-down host.
- Stripe and Anthropic keys can't be rotated automatically by anyone; Keysquid makes that explicit.
- Keysquid doesn't have SOC 2 yet.

## Security

Found a vulnerability? Email **security@keysquid.com**. Please don't open a public issue for security reports.

## License

The agent ([`agent/LICENSE`](agent/LICENSE)), the MCP server and the Node.js SDK are MIT licensed. Everything else in this repository is published so you can review it; it is not open source, and all rights are reserved.

<p align="center"><sub><a href="https://keysquid.com">keysquid.com</a></sub></p>
