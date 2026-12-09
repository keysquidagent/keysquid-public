import type { ApprovalEnvelope } from "@/lib/approvals/core";

/**
 * Agent Vault: AI agents (Claude Code, Codex, custom agents) call APIs and
 * remote MCP servers through the customer's own Keysquid agent, which adds
 * the real credential at the network boundary. The AI agent only ever holds
 * a session token that works through that agent, for the bundle it was
 * granted, until the session ends.
 *
 * Shared by the control plane (which stores rows and ciphertext) and the
 * agent (which opens the ciphertext and enforces everything).
 */

export type VaultServiceRow = {
  id: string;
  workspaceId: string;
  name: string;
  kind: "http" | "mcp";
  host: string;
  envVar: string | null;
  configSealed: string;
  approval: ApprovalEnvelope | null;
};

export type VaultBundleRow = {
  id: string;
  workspaceId: string;
  name: string;
  serviceIds: string[];
  identityIds: string[];
  strict: boolean;
  maxTtlMinutes: number;
  approval: ApprovalEnvelope | null;
};

export type VaultSessionRow = {
  id: string;
  workspaceId: string;
  bundleId: string;
  identityId: string | null;
  label: string;
  expiresAt: Date;
  revokedAt: Date | null;
};

export type VaultState = { services: VaultServiceRow[]; bundles: VaultBundleRow[]; sessions: VaultSessionRow[] };

export type VaultAuth =
  | { type: "bearer"; prefix?: string }
  | { type: "header"; header: string; prefix?: string }
  | { type: "basic"; username: string };

/** What the browser seals to the agent, in one piece, so the host can never be swapped away from its credential. */
export type VaultServiceConfig = {
  /** Exact host (api.github.com) or one wildcard level (*.example.com). */
  host: string;
  /** Only paths under this prefix get the credential (MCP: the server's path, e.g. /mcp). */
  pathPrefix?: string;
  auth: VaultAuth;
  credential: string;
  /** Optional "METHOD /path" rules (path may end in *). Empty = everything under pathPrefix. */
  allow?: string[];
};

export type VaultRequestLog = {
  sessionId: string;
  serviceId: string | null;
  host: string;
  method: string;
  status: number;
  outcome: "injected" | "passthrough" | "blocked";
  ms: number;
  at: string;
};

export const vaultCtx = (serviceId: string) => `vault:${serviceId}`;

export const SESSION_TOKEN_RE = /^kwv_([0-9a-f-]{36})\.(\d{10})\.([A-Za-z0-9_-]{43})$/;

const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const HEADER_RE = /^[A-Za-z0-9-]{1,64}$/;
const RULE_RE = /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|\*) (\/[^\s]*)$/;

/** Validate a sealed service config after the agent opens it. Throws on anything unexpected. */
export function parseServiceConfig(v: unknown): VaultServiceConfig {
  if (!v || typeof v !== "object") throw new Error("service config must be an object");
  const o = v as Record<string, unknown>;
  const host = String(o.host ?? "").toLowerCase();
  if (!HOST_RE.test(host)) throw new Error(`invalid host "${host.slice(0, 80)}"`);
  const pathPrefix = o.pathPrefix === undefined || o.pathPrefix === "" ? undefined : String(o.pathPrefix);
  if (pathPrefix !== undefined && (!pathPrefix.startsWith("/") || pathPrefix.includes("..") || /\s/.test(pathPrefix))) throw new Error("invalid path prefix");
  const a = (o.auth ?? {}) as Record<string, unknown>;
  let auth: VaultAuth;
  if (a.type === "bearer") auth = { type: "bearer", prefix: a.prefix === undefined ? undefined : String(a.prefix).slice(0, 40) };
  else if (a.type === "header") {
    const header = String(a.header ?? "");
    if (!HEADER_RE.test(header) || /^(host|content-length|transfer-encoding|connection)$/i.test(header)) throw new Error("invalid auth header name");
    auth = { type: "header", header, prefix: a.prefix === undefined ? undefined : String(a.prefix).slice(0, 40) };
  } else if (a.type === "basic") auth = { type: "basic", username: String(a.username ?? "").slice(0, 200) };
  else throw new Error("auth type must be bearer, header or basic");
  const credential = String(o.credential ?? "");
  if (!credential || credential.length > 20_000 || /[\r\n]/.test(credential)) throw new Error("invalid credential");
  const allow = Array.isArray(o.allow) ? o.allow.map(String) : [];
  for (const r of allow) if (!RULE_RE.test(r)) throw new Error(`invalid rule "${r.slice(0, 60)}"`);
  return { host, pathPrefix, auth, credential, allow };
}

export function hostMatches(pattern: string, host: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1);
    return h.endsWith(suffix) && h.length > suffix.length && !h.slice(0, -suffix.length).includes(".");
  }
  return h === pattern;
}

/** Path inside the prefix, compared on segment boundaries (/mcp matches /mcp and /mcp/x, not /mcpx). */
export function underPrefix(prefix: string | undefined, path: string): boolean {
  if (!prefix || prefix === "/") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(`${p}/`) || path.startsWith(`${p}?`);
}

export function ruleAllows(rules: string[] | undefined, method: string, path: string): boolean {
  if (!rules?.length) return true;
  const bare = path.split("?")[0]!;
  return rules.some((r) => {
    const m = RULE_RE.exec(r)!;
    if (m[1] !== "*" && m[1] !== method.toUpperCase()) return false;
    const want = m[2]!;
    return want.endsWith("*") ? bare.startsWith(want.slice(0, -1)) : bare === want;
  });
}

/** The header(s) the agent adds; any client-sent header of the same name is removed first. */
export function authHeaders(cfg: VaultServiceConfig): Record<string, string> {
  const a = cfg.auth;
  if (a.type === "bearer") return { authorization: `${a.prefix ?? "Bearer"} ${cfg.credential}` };
  if (a.type === "header") return { [a.header.toLowerCase()]: a.prefix ? `${a.prefix} ${cfg.credential}` : cfg.credential };
  return { authorization: `Basic ${Buffer.from(`${a.username}:${cfg.credential}`).toString("base64")}` };
}

/** Starter templates for the dashboard (the user can change any field). */
export const VAULT_TEMPLATES: { id: string; name: string; kind: "http" | "mcp"; host: string; pathPrefix?: string; auth: VaultAuth; envVar?: string; hint: string }[] = [
  { id: "github", name: "GitHub", kind: "http", host: "api.github.com", auth: { type: "bearer" }, envVar: "GITHUB_TOKEN", hint: "A fine-grained personal access token or a GitHub App token." },
  { id: "openai", name: "OpenAI", kind: "http", host: "api.openai.com", auth: { type: "bearer" }, envVar: "OPENAI_API_KEY", hint: "A project API key." },
  { id: "anthropic", name: "Anthropic API", kind: "http", host: "api.anthropic.com", auth: { type: "header", header: "x-api-key" }, envVar: "ANTHROPIC_API_KEY", hint: "An API key from a workspace with a spend limit." },
  { id: "stripe", name: "Stripe", kind: "http", host: "api.stripe.com", auth: { type: "bearer" }, envVar: "STRIPE_API_KEY", hint: "A restricted key is best." },
  { id: "linear", name: "Linear (API)", kind: "http", host: "api.linear.app", auth: { type: "header", header: "authorization" }, envVar: "LINEAR_API_KEY", hint: "A personal API key." },
  { id: "slack", name: "Slack", kind: "http", host: "slack.com", pathPrefix: "/api", auth: { type: "bearer" }, envVar: "SLACK_BOT_TOKEN", hint: "A bot token (xoxb-…)." },
  { id: "linear-mcp", name: "Linear MCP", kind: "mcp", host: "mcp.linear.app", pathPrefix: "/mcp", auth: { type: "bearer" }, hint: "An API key Linear's MCP server accepts as a Bearer token." },
  { id: "notion-mcp", name: "Notion MCP", kind: "mcp", host: "mcp.notion.com", pathPrefix: "/mcp", auth: { type: "bearer" }, hint: "An integration token." },
  { id: "github-mcp", name: "GitHub MCP", kind: "mcp", host: "api.githubcopilot.com", pathPrefix: "/mcp", auth: { type: "bearer" }, hint: "A GitHub token." },
  { id: "custom", name: "Custom", kind: "http", host: "", auth: { type: "bearer" }, hint: "Any HTTPS API or remote MCP server." },
];
