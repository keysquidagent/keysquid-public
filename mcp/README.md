# Keysquid MCP server

Let Claude, Cursor, Copilot, Codex, Windsurf, Gemini CLI or any MCP client work with your API keys, **without the AI ever seeing one**.

Your AI can check the health of every key, copy a Stripe or OpenAI setup from one project to another, find leaked keys in your repo and move them into Keysquid, and run your tests with real secrets. It can't read a value. If it wants to rotate, kill or delete something, it has to ask you, and you approve with your passkey.

## The rule

The AI never receives a secret value. This is enforced in code, not just written in a prompt:

- No tool returns a value, and there is no setting that makes one. (`get_secret` and `KEYSQUID_MCP_REVEAL` were removed in 0.2.0.)
- No tool accepts a value from the AI. When a value is needed, `request_secret` gives the user a link. They paste the value in their browser, where it is encrypted to their own agent.
- Every tool result passes through a redactor that knows every value this process has handled. It removes them, including base64, URL-encoded, JSON-escaped and hex forms.
- The identity made under **Settings → Connect your AI** is *names-only*. Your agent refuses to give it any value, even if the AI reads the credentials from its own config file.
- The client secret never goes to Keysquid's servers. The MCP server signs each request with a key derived from the secret.

## Three tiers

| Tier | Tools | What happens |
| --- | --- | --- |
| **Read** | `overview`, `list_projects`, `list_secrets`, `list_connections`, `where_used`, `audit_query`, `check_request`, `scan_for_secrets` | Runs straight away. Names and metadata only. |
| **Change** | `request_secret`, `create_project`, `reuse_connections`, `set_schedule`, `set_spend_cap`, `add_sync`, `import_env`, `fix_leak`, `start_agent_vault_session`, `run_with_secrets` (opt-in) | Runs, and shows in Activity as "AI via MCP (name)". |
| **Needs your passkey** | `rotate`, `rotate_all`, `kill`, `delete` | Never runs directly. First a dry run (what changes, where the new key goes, expected downtime). Then a request link you approve with your passkey. The AI polls `check_request`. |

Everything is limited to what the machine identity's grants allow. The server never gives itself more access.

## Set it up (2 minutes)

1. In Keysquid, open **Settings → Connect your AI**. Pick the projects your AI may use and click **Connect your AI**. Read-only is the default.
2. Copy the config for your app from the tabs (Claude Code, Cursor, VS Code, Codex, Windsurf, Gemini CLI, Other).
3. If you have passkey approvals turned on, approve the new identity under **Approvals**.
4. Ask your AI: *"Give me a Keysquid overview."*

Or tell your AI coding agent: `set up keysquid - https://keysquid.com/llms.txt`

Claude Code, as one line (this works in PowerShell too):

```
claude mcp add keysquid -e KEYSQUID_AGENT_URL=http://keysquid-agent:8787 -e KEYSQUID_CLIENT_ID=… -e KEYSQUID_CLIENT_SECRET=… -- npx -y keysquid-mcp
```

### Settings

| Variable | What it's for |
| --- | --- |
| `KEYSQUID_AGENT_URL` | Your agent's local API, e.g. `http://keysquid-agent:8787`. Used by `import_env`, `run_with_secrets` and Agent Vault. |
| `KEYSQUID_URL` | The Keysquid app. Default `https://keysquid.com`. |
| `KEYSQUID_CLIENT_ID`, `KEYSQUID_CLIENT_SECRET` | The machine identity (or `KEYSQUID_TOKEN` for token auth). |
| `KEYSQUID_PROJECT`, `KEYSQUID_ENV` | Defaults, so you don't have to name them every time. |
| `KEYSQUID_MCP_READONLY=1` | Read tools only. |
| `KEYSQUID_MCP_RUN=1` | Turns on `run_with_secrets`. Off by default. |
| `KEYSQUID_MCP_RUN_ALLOW` | Programs `run_with_secrets` may start, comma separated. Default: common build and test tools (`npm`, `pnpm`, `yarn`, `node`, `pytest`, `go`, `cargo`, `make`…). |

## Things to ask

- "Give me a Keysquid overview." Which keys were never rotated, which are overdue, which haven't been used in 90 days, leaks, and whether your agent is online.
- "Use the same Stripe and OpenAI connections as project api for project billing." New keys are made through the same connections, with the same settings and schedule. There's nothing to reconnect.
- "Create a project called mobile, like api." The environments, folders and secret names are copied, never the values. You get one link to paste the values that are still missing.
- "Rotate every key older than 90 days." You see the plan first, then approve it with your passkey.
- "What breaks if I kill STRIPE_SECRET_KEY?" You see every environment, platform, sync, identity and Agent Vault service that uses it.
- "Who touched DATABASE_URL this week?"
- "Move my .env into Keysquid and take the values out of the file."
- "Scan this repo for leaked keys and fix them." `fix_leak` moves `.env` values into Keysquid and asks you to approve rotating the leaked keys.
- "Run npm test with the dev secrets." This needs `KEYSQUID_MCP_RUN=1`.
- "I need a Resend key for prod. Ask me for it." You get a link and paste the key in your browser.
- "Cap the OpenAI key at $50 a month." This works where the provider supports per-key spend caps.

## run_with_secrets: residual risk

`run_with_secrets` starts one program with your project's secrets as environment variables. Before the output reaches the AI, every value is redacted, including its encoded forms. Guard rails:

- It runs nothing until you set `KEYSQUID_MCP_RUN=1` and turn on "Allow run_with_secrets" for the identity.
- No shell is used. The program must be on the allowlist, and inline code such as `node -e` or `python -c` is refused.
- Secret values never appear on the command line.
- It has a timeout (2 minutes by default, 10 at most) and an output cap.

**The risk that remains:** a program can do anything with the values it is given. A test file, or an npm script the AI just wrote, could send them over the network or scramble them so no filter recognises them. Only turn this on for repos and AIs you trust. Keep the identity's grants to dev or staging, and use the agent's allowlist to pin where keys may go.

## How it works

- **Names and metadata** come from Keysquid's control plane: `POST /api/v1/mcp/<operation>`. Each request is authenticated as the machine identity with an HMAC over the method, path, time, a one-time nonce and the body hash. The HMAC key is sha256(client secret), which is exactly what Keysquid already stores. Requests are rate limited, scoped to the identity's grants and audited. With passkey approvals on, the identity must be approved, just as your agent requires.
- **Values** only move between this process and your agent: `import_env` writes them, and `run_with_secrets` reads them for a child process. They never go to Keysquid or to the AI.
- **Approvals** are stored as requests that you open at `/app/mcp/requests/<id>`. Your passkey signs the exact plan the AI saw. Only then are the rotations queued.

## Build and publish

From the repository root, `npm run build:mcp` writes `dist/mcp/keysquid-mcp.mjs`, a single file with no dependencies. To publish it as `keysquid-mcp`, put that file in a package whose `bin` points to it, then run `npm publish --access public`.

## Claude and ChatGPT (remote, no install)

Claude and ChatGPT in the browser or desktop app can't start a local server, so Keysquid also runs a remote MCP server at `https://keysquid.com/mcp` (Streamable HTTP with OAuth 2.1: dynamic client registration, PKCE S256, rotating refresh tokens). Add it as a connector, sign in, and pick the projects and access on the consent screen (read-only by default). It offers the same read, change and passkey-approval tools as this package, limited to what was ticked; `run_with_secrets`, `import_env`, `scan_for_secrets`, `fix_leak` and `start_agent_vault_session` stay local because they work with values on your machine. Each connection is a names-only machine identity, audited as `mcp:oauth:<app name>`; see and disconnect them at `/oauth/apps`. Code: `src/lib/oauth/*`, `src/lib/mcp/remote*.ts`, `src/app/mcp`, `src/app/oauth`. Directory submission packs: `docs/directory/`.
