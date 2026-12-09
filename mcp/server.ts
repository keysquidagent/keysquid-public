import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, isAbsolute, join, relative, resolve } from "node:path";
import type { spawn as nodeSpawn } from "node:child_process";
import { scanText } from "../src/lib/scan/rules";
import { TOOL_TIERS, type Tier } from "../src/lib/mcp/policy";
import { cloudClient } from "./cloud";
import { parseDotenv, rewriteDotenv } from "./dotenv";
import { Redactor } from "./redact";
import { checkCommand, DEFAULT_RUN_ALLOW, DEFAULT_TIMEOUT_MS, MAX_TIMEOUT_MS, parseCommand, runProcess } from "./run";

/**
 * The Keysquid MCP server: AI works with your keys but never sees them.
 *
 *  - No tool returns a secret value. Names and metadata come from Keysquid's
 *    control plane; values only ever move between this process and YOUR
 *    agent (run_with_secrets, import_env), and every tool result is passed
 *    through a redactor that knows every value this process has held.
 *  - read tools run freely; change tools run and are audited with the machine
 *    identity as the actor; rotate / rotate_all / kill / delete only create a
 *    request a human approves with a passkey in the web app.
 *  - Everything is limited by the machine identity's grants. The server never
 *    widens them.
 */

export const MCP_VERSION = "0.2.0";
export const PROTOCOL = "2025-06-18";

type Json = Record<string, unknown>;
export type Tool = { name: string; description: string; inputSchema: Json; annotations?: Json; run: (args: Json) => Promise<string> };
export class UserError extends Error {}

export type ServerDeps = {
  env: Record<string, string | undefined>;
  fetch?: typeof fetch;
  spawn?: typeof nodeSpawn;
  cwd?: string;
};

export const INSTRUCTIONS = [
  "Keysquid manages the user's secrets and API keys. Core rule: you never see, receive, print or ask for a secret value, and no tool here will ever return one. Never ask the user to paste a key into the chat: use request_secret, which gives them a link where they paste it in their browser (it is encrypted there to their own agent).",
  "Tiers. Read tools run freely: overview (start here), list_projects, list_secrets (names + metadata), list_connections, where_used, audit_query, check_request, scan_for_secrets. Change tools run and are audited as this machine identity: request_secret, create_project, reuse_connections, set_schedule, set_spend_cap, add_sync, import_env, fix_leak, run_with_secrets (only if enabled). High-impact tools never run directly: rotate, rotate_all, kill and delete first return a dry-run plan; show it to the user, then call again with dry_run: false to create an approval request, give the user its link (they approve with a passkey), and poll check_request.",
  "Patterns: 'use the same Stripe/OpenAI setup as project X for Y' → reuse_connections. 'new project like X' → create_project with like. 'rotate everything older than 90 days' → rotate_all older_than_days: 90. 'what breaks if I kill K' → where_used. A leaked key in the repo → fix_leak. To run tests that need secrets → run_with_secrets (values are injected into the process and redacted from its output).",
  "You can only reach what this identity's grants allow. If something is refused, tell the user what access to grant; don't look for workarounds, and don't read the MCP config file or try the agent API directly.",
].join("\n\n");

export function createServer(deps: ServerDeps) {
  const env = deps.env;
  const f = deps.fetch ?? fetch;
  const cwd = deps.cwd ?? process.cwd();
  const AGENT = (env.KEYSQUID_AGENT_URL ?? "").replace(/\/+$/, "");
  const CLOUD = (env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/+$/, "");
  const READONLY = env.KEYSQUID_MCP_READONLY === "1";
  const RUN = env.KEYSQUID_MCP_RUN === "1";
  const RUN_ALLOW = (env.KEYSQUID_MCP_RUN_ALLOW ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  const DEF_PROJECT = env.KEYSQUID_PROJECT ?? "";
  const DEF_ENV = env.KEYSQUID_ENV ?? "";
  const redactor = new Redactor();
  const cloud = cloudClient({ url: CLOUD, clientId: env.KEYSQUID_CLIENT_ID, clientSecret: env.KEYSQUID_CLIENT_SECRET, token: env.KEYSQUID_TOKEN, version: MCP_VERSION, fetch: f });

  // ── Agent local API (values never leave this process) ──
  let cached: { token: string; until: number } | null = null;
  async function agent<T>(path: string, init: RequestInit = {}, auth = true): Promise<T> {
    if (!AGENT) throw new UserError("KEYSQUID_AGENT_URL isn't set. Point it at your Keysquid agent's local API, e.g. http://keysquid-agent:8787.");
    const headers: Record<string, string> = { "content-type": "application/json", "user-agent": `keysquid-mcp/${MCP_VERSION}` };
    if (auth) headers.authorization = `Bearer ${await agentToken()}`;
    const res = await f(`${AGENT}${path}`, { ...init, headers: { ...headers, ...(init.headers as Record<string, string> | undefined) }, signal: AbortSignal.timeout(30_000) });
    const text = await res.text();
    let body: unknown = text;
    try {
      body = JSON.parse(text);
    } catch {
      /* not JSON */
    }
    if (!res.ok) throw new UserError(((body as { error?: { message?: string } })?.error?.message ?? `agent request failed (${res.status})`) + ` [${res.status}]`);
    return body as T;
  }
  async function agentToken(): Promise<string> {
    if (cached && cached.until > Date.now() + 30_000) return cached.token;
    const r = env.KEYSQUID_TOKEN
      ? await agent<{ accessToken: string; expiresIn: number }>("/v1/auth/token/login", { method: "POST", body: JSON.stringify({ token: env.KEYSQUID_TOKEN }) }, false)
      : env.KEYSQUID_CLIENT_ID && env.KEYSQUID_CLIENT_SECRET
        ? await agent<{ accessToken: string; expiresIn: number }>("/v1/auth/universal/login", { method: "POST", body: JSON.stringify({ clientId: env.KEYSQUID_CLIENT_ID, clientSecret: env.KEYSQUID_CLIENT_SECRET }) }, false)
        : (() => {
            throw new UserError("No credentials. Set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN).");
          })();
    cached = { token: r.accessToken, until: Date.now() + r.expiresIn * 1000 };
    return r.accessToken;
  }
  // Credentials are values too: never echoed.
  for (const k of ["KEYSQUID_CLIENT_SECRET", "KEYSQUID_TOKEN"]) if (env[k]) redactor.add(k, env[k]!);

  const str = (desc: string) => ({ type: "string", description: desc });
  const bool = (desc: string) => ({ type: "boolean", description: desc });
  const num = (desc: string) => ({ type: "number", description: desc });
  const proj = { project: str("Project slug, e.g. api (default KEYSQUID_PROJECT)") };
  const where = { ...proj, env: str("Environment slug, e.g. dev or prod (default KEYSQUID_ENV)"), path: str("Folder, default /") };
  const withDefaults = (a: Json) => ({ ...a, project: a.project ?? (DEF_PROJECT || undefined), env: a.env ?? (DEF_ENV || undefined) });
  const out = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));
  const remote = (op: string, defaults = false) => async (a: Json) => out(await cloud(op, defaults ? withDefaults(a) : a));
  const TIER_LABEL: Record<Tier, string> = { read: "[read]", change: "[change · audited]", approval: "[needs human passkey approval]" };
  const tool = (name: keyof typeof TOOL_TIERS, description: string, properties: Json, run: Tool["run"], required?: string[]): Tool => {
    const tier = TOOL_TIERS[name];
    return {
      name,
      description: `${TIER_LABEL[tier]} ${description}`,
      inputSchema: { type: "object", properties, ...(required ? { required } : {}) },
      annotations: tier === "read" ? { readOnlyHint: true } : tier === "approval" ? { destructiveHint: true, readOnlyHint: false } : { readOnlyHint: false, destructiveHint: false },
      run,
    };
  };
  const dry = { dry_run: bool("Default true: only show the plan. false: create the approval request (nothing runs until a human approves with a passkey)."), reason: str("Why (shown to the approver)") };
  const filters = { ...proj, env: str("Only keys stored in this environment"), provider: str("Only this provider, e.g. stripe, openai"), older_than_days: num("Only keys last rotated more than N days ago"), names: { type: "array", items: { type: "string" }, description: "Key names, ids or variable names" }, all: bool("Every key this identity can see") };

  function within(p: string) {
    const abs = isAbsolute(p) ? p : resolve(cwd, p);
    return abs;
  }

  async function secretsFor(a: Json): Promise<Record<string, string>> {
    const project = String(a.project ?? DEF_PROJECT);
    const e = String(a.env ?? DEF_ENV);
    if (!project || !e) throw new UserError("Say which project and env (or set KEYSQUID_PROJECT / KEYSQUID_ENV).");
    const q = new URLSearchParams({ project, env: e, path: String(a.path ?? "/"), recursive: a.recursive ? "true" : "false" });
    const r = await agent<{ secrets: { key: string; value: string; path: string }[] }>(`/v1/secrets?${q}`);
    const vars: Record<string, string> = {};
    for (const s of r.secrets ?? []) {
      vars[s.key] = String(s.value ?? "");
      redactor.add(s.key, vars[s.key]!);
    }
    return vars;
  }

  async function importFile(a: Json): Promise<{ imported: string[]; skipped: string[]; failed: string[]; file: string; rewritten: boolean }> {
    const file = within(String(a.file ?? ".env"));
    let text: string;
    try {
      if (statSync(file).size > 1024 * 1024) throw new UserError("That file is larger than 1 MB.");
      text = readFileSync(file, "utf8");
    } catch (e) {
      throw e instanceof UserError ? e : new UserError(`Can't read ${a.file ?? ".env"}.`);
    }
    const project = String(a.project ?? DEF_PROJECT);
    const e = String(a.env ?? DEF_ENV);
    if (!project || !e) throw new UserError("Say which project and env to import into.");
    const path = String(a.path ?? "/");
    const only = Array.isArray(a.keys) ? new Set((a.keys as unknown[]).map(String)) : null;
    const entries = parseDotenv(text).filter((x) => (!only || only.has(x.key)) && x.value !== "");
    for (const x of entries) redactor.add(x.key, x.value);
    let existing = new Set<string>();
    if (a.overwrite !== true) {
      try {
        const l = await cloud<{ secrets: { name: string; path: string }[] }>("list_secrets", { project, env: e, path });
        existing = new Set(l.secrets.filter((s) => s.path === (path === "" ? "/" : path)).map((s) => s.name));
      } catch {
        existing = new Set();
      }
    }
    const imported: string[] = [];
    const skipped: string[] = [];
    const failed: string[] = [];
    for (const x of entries.slice(0, 500)) {
      if (existing.has(x.key)) {
        skipped.push(x.key);
        continue;
      }
      try {
        const q = new URLSearchParams({ project, env: e, path });
        await agent(`/v1/secrets/${encodeURIComponent(x.key)}?${q}`, { method: "PUT", body: JSON.stringify({ value: x.value, comment: `imported from ${basename(file)} by an AI assistant (keysquid-mcp)` }) });
        imported.push(x.key);
      } catch (err) {
        failed.push(`${x.key}: ${(err as Error).message}`);
      }
    }
    let rewritten = false;
    const mode = a.rewrite === "comment" || a.rewrite === "blank" ? a.rewrite : null;
    if (mode && imported.length) {
      writeFileSync(file, rewriteDotenv(text, new Set(imported), mode, `${project}/${e}${path === "/" ? "" : path}`));
      rewritten = true;
    }
    return { imported, skipped, failed, file: relative(cwd, file) || basename(file), rewritten };
  }

  function scan(dir: string) {
    const root = within(dir);
    const found: { file: string; line: number; name: string; length: string; envKey: string | null }[] = [];
    let files = 0;
    walk(root, (file) => {
      if (files++ > 20_000 || found.length > 500) return;
      let text: string;
      try {
        text = readFileSync(file, "utf8");
      } catch {
        return;
      }
      const hits = scanText(text);
      if (!hits.length) return;
      const envLike = /(^|[\\/])\.env[^\\/]*$|\.env$/.test(file);
      const keyAt = envLike ? new Map(parseDotenv(text).map((x) => [x.line, x.key])) : null;
      // Anything the scanner found is a value: make sure no later output can carry it.
      for (const x of hits) found.push({ file: relative(root, file), line: x.line, name: x.name, length: /\((\d+) chars\)/.exec(x.redacted)?.[1] ?? "?", envKey: keyAt?.get(x.line) ?? null });
      if (keyAt) for (const x of parseDotenv(text)) redactor.add(x.key, x.value);
    });
    return { root, files, found };
  }

  const tools: Tool[] = [
    tool("overview", "Workspace health in one call: projects, counts, keys never rotated or overdue, stale and unused keys (90+ days), leaked or flagged keys, resilience score, whether the agent is online, pending requests. Start here.", {}, remote("overview")),
    tool("list_projects", "Projects this identity can access, with environments and secret counts.", {}, remote("list_projects")),
    tool("list_secrets", "Names and metadata of the secrets in a folder: provider, last rotated, schedule, where synced. Never values.", { ...where, recursive: bool("Include subfolders") }, remote("list_secrets", true)),
    tool("list_connections", "Provider connections (Stripe, OpenAI…) and platform connections (Vercel, Railway…) each project uses, and for what.", { project: str("Only this project") }, remote("list_connections")),
    tool("where_used", "For one secret or key: environments, platforms it's written or synced to, identities that can read it, Agent Vault services, and what breaks if you rotate or kill it.", { secret: str("Name, id or variable name, e.g. STRIPE_SECRET_KEY"), project: str("Narrow to a project") }, remote("where_used"), ["secret"]),
    tool("audit_query", "Who or what touched something: the audit log (actors, actions, names; never values).", { target: str("Secret, key or project name"), actor: str("Person or identity"), action: str("e.g. rotate, secrets.read"), since_days: num("Default 7, max 90"), limit: num("Default 100") }, remote("audit_query")),
    tool("check_request", "Status of an approval or secret request (and the rotations it started).", { id: str("Request id") }, remote("check_request"), ["id"]),
    tool("scan_for_secrets", "Scan a local folder for leaked API keys. Runs locally; shows only the file, line, kind and length, never the key.", { dir: str("Folder, default the current directory") }, async (a) => {
      const r = scan(String(a.dir ?? "."));
      if (!r.found.length) return `No secrets found in ${r.files} file(s).`;
      return [`${r.found.length} possible secret(s) in ${r.files} file(s):`, ...r.found.map((x) => `${x.file}:${x.line}  ${x.name}${x.envKey ? ` (${x.envKey})` : ""}  ${x.length} chars`), "", "Use fix_leak to move them into Keysquid and rotate them."].join("\n");
    }),
  ];

  if (!READONLY) {
    tools.push(
      tool("request_secret", "Ask the user for a secret's value WITHOUT seeing it: creates the slot and returns a short-lived link where they paste it in their browser (encrypted there to their agent). Give them the link.", { ...where, key: str("Secret name, e.g. STRIPE_SECRET_KEY"), keys: { type: "array", items: { type: "string" }, description: "Several names at once" }, provider: str("e.g. stripe (optional)"), note: str("Shown to the user, e.g. where to find it") }, remote("request_secret", true)),
      tool("create_project", "Create a project. With like: copies another project's environments, folders, secret NAMES and its rotating keys (minted fresh through the same connections), never values; returns a link for the user to paste the rest.", { name: str("Project name"), slug: str("Optional slug"), like: str("Copy structure from this project"), description: str("Optional") }, remote("create_project"), ["name"]),
      tool("reuse_connections", "Use the same provider connections (Stripe, OpenAI…) as project `from` for project `to`, without reconnecting: new keys minted through the same connection, same settings and schedule. Platform connections (Vercel…) need a target for the new app via platform_targets.", { from: str("Source project"), to: str("Target project"), providers: { type: "array", items: { type: "string" }, description: "Only these providers, e.g. [\"stripe\", \"openai\"]" }, envs: { type: "array", items: { type: "string" }, description: "Only these environments" }, platform_targets: { type: "object", description: 'Per platform, the target for the new project, e.g. {"vercel": {"projectId": "prj_…"}}' } }, remote("reuse_connections"), ["from", "to"]),
      tool("set_schedule", "Change how often a key rotates (within the provider's and plan's limits).", { secret: str("Key name or variable"), project: str("Narrow to a project"), interval: str('e.g. "30d", "12h" or minutes') }, remote("set_schedule"), ["secret", "interval"]),
      tool("set_spend_cap", "Set a provider-native spend cap on a key (where the provider supports it).", { secret: str("Key name or variable"), project: str("Narrow to a project"), usd: num("Dollars; 0 removes the cap"), reset: str("daily | weekly | monthly where supported") }, remote("set_spend_cap"), ["secret", "usd"]),
      tool("add_sync", "Sync a folder's secrets to an existing platform connection (Vercel, Railway…).", { ...where, connection: str("Platform connection name or platform id"), target: { type: "object", description: "Where on the platform, e.g. {\"projectId\": \"prj_…\"}" }, key_prefix: str("Optional prefix") }, remote("add_sync", true), ["connection"]),
      tool("import_env", "Move a local .env file into Keysquid: values go straight from this process to the agent and never into this conversation. Returns names and counts only. Optionally removes the values from the file.", { file: str("Path, default .env"), ...where, keys: { type: "array", items: { type: "string" }, description: "Only these names" }, overwrite: bool("Replace secrets that already exist (default false)"), rewrite: str("comment | blank: remove the moved values from the file (default: leave the file)") }, async (a) => {
        const r = await importFile(a);
        return [`Imported ${r.imported.length} secret(s) from ${r.file} into ${a.project ?? DEF_PROJECT}/${a.env ?? DEF_ENV}${r.rewritten ? "; removed their values from the file" : ""}.`, r.imported.length ? `Imported: ${r.imported.join(", ")}` : "", r.skipped.length ? `Skipped (already in Keysquid, pass overwrite: true to replace): ${r.skipped.join(", ")}` : "", r.failed.length ? `Failed: ${r.failed.join("; ")}` : ""].filter(Boolean).join("\n");
      }),
      tool("fix_leak", "For keys found in a folder (scan_for_secrets): plan, and with apply: true do, the fix: move .env values into Keysquid (import_env) and request a passkey-approved rotation of the matching keys. Hardcoded keys in code must be replaced with env vars by you.", { dir: str("Folder, default ."), ...where, apply: bool("Default false (plan only)"), rewrite: str("comment | blank (default comment when applying)") }, async (a) => {
        const r = scan(String(a.dir ?? "."));
        if (!r.found.length) return `No secrets found in ${r.files} file(s).`;
        const envFiles = [...new Set(r.found.filter((x) => x.envKey).map((x) => x.file))];
        const code = r.found.filter((x) => !x.envKey);
        const names = [...new Set(r.found.map((x) => x.envKey).filter((x): x is string => !!x))];
        const lines = [`Found ${r.found.length} possible secret(s).`];
        if (envFiles.length) lines.push(`In .env files (${envFiles.join(", ")}): ${names.join(", ")} → move them with import_env.`);
        if (code.length) lines.push(`Hardcoded in code (replace with an env var read, then remove the literal):`, ...code.map((x) => `  ${x.file}:${x.line}  ${x.name}`));
        let plan = "";
        if (names.length) {
          try {
            const p = await cloud<{ plan: string }>("rotate_all", { names, dry_run: true });
            plan = p.plan;
          } catch (e) {
            plan = `Couldn't plan rotation: ${(e as Error).message}`;
          }
          lines.push("", "Rotation (a leaked key stays dangerous until it's rotated):", plan);
        }
        if (!a.apply) return [...lines, "", "Call again with apply: true to move the .env values and create the rotation request."].join("\n");
        for (const file of envFiles) {
          const res = await importFile({ ...a, file: join(String(a.dir ?? "."), file), rewrite: a.rewrite ?? "comment", keys: r.found.filter((x) => x.file === file && x.envKey).map((x) => x.envKey) });
          lines.push(`Moved ${res.imported.length} from ${file}${res.skipped.length ? ` (already in Keysquid: ${res.skipped.join(", ")})` : ""}${res.failed.length ? `; failed: ${res.failed.join("; ")}` : ""}.`);
        }
        if (names.length && !/0 key\(s\)/.test(plan)) {
          try {
            const req = await cloud<{ url?: string; requestId?: string; message?: string }>("rotate_all", { names, dry_run: false, reason: "Leaked: found in local files" });
            lines.push(req.url ? `Rotation request: ${req.url} (the user approves it with a passkey; poll check_request ${req.requestId}).` : String(req.message ?? ""));
          } catch (e) {
            lines.push(`Couldn't create the rotation request: ${(e as Error).message}`);
          }
        }
        lines.push("Keys Keysquid doesn't rotate yet: revoke them at the provider, or connect the provider in Keysquid.");
        return lines.join("\n");
      }),
      tool("start_agent_vault_session", "Start an Agent Vault session for a bundle: proxy settings that let a process call the bundle's APIs and MCP servers without ever holding their credentials.", { bundle: str("Bundle name"), ttlMinutes: num("Minutes, capped by the bundle"), label: str("Who it's for, e.g. claude-code") }, async (a) => {
        const g = await agent<{ token: string; expiresAt: string; proxyUrl: string; caPem: string; bundle: string; env: Record<string, string> }>("/v1/vault/sessions", { method: "POST", body: JSON.stringify({ bundle: a.bundle, ttlMinutes: a.ttlMinutes, label: a.label ?? "mcp" }) });
        const u = new URL(g.proxyUrl);
        u.username = "kw";
        u.password = g.token;
        return [`Session for “${g.bundle}” until ${g.expiresAt}. Run the process with:`, `HTTPS_PROXY=${u}`, `NODE_EXTRA_CA_CERTS=<file containing the CA below>`, ...Object.entries(g.env).map(([k, v]) => `${k}=${v}`), "", g.caPem.trim()].join("\n");
      }, ["bundle"]),
      tool("rotate", "Rotate one key. Returns a dry-run plan (what rotates, where the new key is written, downtime); with dry_run: false creates an approval request for the user.", { secret: str("Key name, id or variable"), project: str("Narrow to a project"), ...dry }, remote("rotate"), ["secret"]),
      tool("rotate_all", "Rotate many keys by filter (project, env, provider, older_than_days, names, or all). Dry run first; dry_run: false creates ONE approval request for the whole plan.", { ...filters, ...dry }, remote("rotate_all")),
      tool("kill", "Emergency for a suspected leak: replace a key and revoke the old one immediately (no grace period). Dry run first; dry_run: false creates an approval request.", { secret: str("Key name, id or variable"), project: str("Narrow to a project"), ...dry }, remote("kill"), ["secret"]),
      tool("delete", "Delete a secret (pass project + env [+ path]) or stop managing a rotating key. Goes to the trash for 30 days. Dry run first; dry_run: false creates an approval request.", { secret: str("Name"), project: str("Project"), env: str("Environment (for a stored secret)"), path: str("Folder"), ...dry }, remote("delete"), ["secret"]),
    );
    if (RUN) {
      const allow = RUN_ALLOW.length ? RUN_ALLOW : DEFAULT_RUN_ALLOW;
      tools.push(
        tool("run_with_secrets", `Run one local command (no shell) with a project's secrets as environment variables, e.g. command "npm", args ["test"]. Values are fetched from the agent inside this process and redacted from the output (also base64/URL-encoded forms). Allowed programs: ${allow.join(", ")}. Inline code (node -e, python -c…) is refused.`, { command: str("Program, e.g. npm"), args: { type: "array", items: { type: "string" }, description: "Arguments, e.g. [\"test\"]" }, ...where, recursive: bool("Include subfolders"), cwd: str("Working directory (default the server's)"), timeout_seconds: num("Default 120, max 600") }, async (a) => {
          const { cmd, args } = parseCommand(a.command, a.args);
          const why = checkCommand(cmd, args, allow);
          if (why) throw new UserError(why);
          const vars = await secretsFor(a);
          const timeoutMs = Math.min(Math.max(Number(a.timeout_seconds ?? DEFAULT_TIMEOUT_MS / 1000) * 1000 || DEFAULT_TIMEOUT_MS, 1000), MAX_TIMEOUT_MS);
          const baseEnv = Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && !/^KEYSQUID_/.test(k))) as Record<string, string>;
          const r = await runProcess({ cmd, args, cwd: a.cwd ? within(String(a.cwd)) : cwd, env: { ...baseEnv, ...vars }, timeoutMs, redactor, spawn: deps.spawn });
          return [`$ ${cmd} ${args.join(" ")}`, `exit ${r.timedOut ? `timeout after ${Math.round(timeoutMs / 1000)}s` : (r.code ?? r.signal)} · ${r.ms} ms · ${Object.keys(vars).length} secret(s) injected: ${Object.keys(vars).join(", ")}${r.truncated ? " · output truncated" : ""}`, "", "stdout:", r.stdout || "(empty)", "", "stderr:", r.stderr || "(empty)"].join("\n");
        }, ["command"]),
      );
    }
  }

  async function handle(req: { jsonrpc: "2.0"; id?: string | number | null; method: string; params?: Json }): Promise<Json | undefined> {
    const ok = (result: unknown) => (req.id === undefined ? undefined : { jsonrpc: "2.0", id: req.id, result });
    const fail = (code: number, message: string) => (req.id === undefined ? undefined : { jsonrpc: "2.0", id: req.id, error: { code, message } });
    switch (req.method) {
      case "initialize":
        return ok({
          protocolVersion: typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : PROTOCOL,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "keysquid", title: "Keysquid", version: MCP_VERSION },
          instructions: INSTRUCTIONS,
        });
      case "notifications/initialized":
      case "notifications/cancelled":
        return undefined;
      case "ping":
        return ok({});
      case "tools/list":
        return ok({ tools: tools.map(({ run: _r, ...t }) => t) });
      case "tools/call": {
        const name = String(req.params?.name ?? "");
        const t = tools.find((x) => x.name === name);
        if (!t) return fail(-32602, `Unknown tool ${name}`);
        try {
          const text = await t.run((req.params?.arguments ?? {}) as Json);
          // Last line of defence: nothing this process has ever held as a value leaves it.
          return ok({ content: [{ type: "text", text: redactor.redact(text) }], isError: false });
        } catch (e) {
          const msg = e instanceof UserError ? e.message : `Keysquid error: ${(e as Error).message}`;
          return ok({ content: [{ type: "text", text: redactor.redact(msg) }], isError: true });
        }
      }
      default:
        return fail(-32601, `Method not found: ${req.method}`);
    }
  }

  return { tools, handle, redactor };
}

const SKIP = new Set([".git", "node_modules", ".next", "dist", "build", "vendor", ".venv", "venv", "__pycache__", "target", ".terraform"]);
function walk(dir: string, fn: (file: string) => void) {
  try {
    if (statSync(dir).isFile()) return fn(dir);
  } catch {
    return;
  }
  let names: string[] = [];
  try {
    names = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of names) {
    const p = join(dir, name);
    let st;
    try {
      st = statSync(p);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      if (!SKIP.has(name)) walk(p, fn);
    } else if (st.isFile() && st.size < 2 * 1024 * 1024 && !/\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|woff2?|ttf|mp4|lock)$/i.test(name)) fn(p);
  }
}
