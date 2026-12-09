/**
 * Keysquid MCP server: AI works with your keys but can never see them.
 * See mcp/README.md and mcp/server.ts.
 *
 *   claude mcp add keysquid -e KEYSQUID_AGENT_URL=http://keysquid-agent:8787 \
 *     -e KEYSQUID_CLIENT_ID=… -e KEYSQUID_CLIENT_SECRET=… -- npx -y keysquid-mcp
 *
 * Environment:
 *   KEYSQUID_AGENT_URL                           your agent's local API (for import_env, run_with_secrets, Agent Vault)
 *   KEYSQUID_URL                                 Keysquid web app, default https://keysquid.com
 *   KEYSQUID_CLIENT_ID + KEYSQUID_CLIENT_SECRET  machine identity (Settings → Connect your AI), or
 *   KEYSQUID_TOKEN                               token auth
 *   KEYSQUID_PROJECT, KEYSQUID_ENV               defaults for tool calls
 *   KEYSQUID_MCP_READONLY=1                      read tools only
 *   KEYSQUID_MCP_RUN=1                           enable run_with_secrets
 *   KEYSQUID_MCP_RUN_ALLOW=npm,pytest            programs run_with_secrets may start (default: common build/test tools)
 *
 * There is no way to make it return a secret value: get_secret and
 * KEYSQUID_MCP_REVEAL were removed in 0.2.0.
 *
 * Transport: MCP over stdio (newline-delimited JSON-RPC 2.0).
 */
import "@/lib/env-compat";
import { createServer, MCP_VERSION } from "./server";

export { MCP_VERSION, createServer };

const server = createServer({ env: process.env });
export const handle = server.handle;

if (process.argv[1] && /keysquid-mcp|mcp[\\/]index/.test(process.argv[1])) {
  let buf = "";
  let inflight = 0;
  let ended = false;
  const write = (msg: unknown) => {
    if (msg) process.stdout.write(JSON.stringify(msg) + "\n");
  };
  const done = () => {
    if (ended && inflight === 0) process.exit(0);
  };
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", (chunk: string) => {
    buf += chunk;
    if (buf.length > 4 * 1024 * 1024) buf = "";
    let i: number;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg: Parameters<typeof handle>[0];
      try {
        msg = JSON.parse(line);
      } catch {
        write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
        continue;
      }
      inflight++;
      void handle(msg)
        .then(write)
        .catch((e) => write(msg.id === undefined ? undefined : { jsonrpc: "2.0", id: msg.id, error: { code: -32603, message: server.redactor.redact((e as Error).message) } }))
        .finally(() => {
          inflight--;
          done();
        });
    }
  });
  process.stdin.on("end", () => {
    ended = true;
    done();
  });
}
