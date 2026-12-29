/**
 * keysquid: the command-line client for Keysquid's secrets manager.
 *
 * It talks to YOUR agent (never to Keysquid's cloud for values): the agent
 * decrypts inside your network and returns secrets to authorised machine
 * identities.
 *
 *   keysquid init --project backend --env dev            write .keysquid.json in this repo
 *   keysquid login --url http://keysquid-agent:8787          store an identity's credentials (0600)
 *   keysquid run -- npm start                            run with secrets as environment variables
 *                                                       (op://vault/item/field values are read with 1Password's
 *                                                       `op read`, so you can migrate one variable at a time; --no-op skips)
 *   keysquid export --format dotenv|json|yaml|shell      print secrets
 *   keysquid secrets list | get KEY | set KEY VALUE      (set reads stdin with VALUE "-")
 *   keysquid scan [dir] [--staged] [--json]              find leaked secrets (exit 1 if any)
 *   keysquid scan install-hook                           add a git pre-commit hook
 *   keysquid scan --history | --ai-configs | --machine   scan git history, AI tool configs, this computer
 *   keysquid scan --report                               send findings (metadata only) to Keysquid to match and rotate
 *   keysquid review [--base main] [--post]               AI code review (your own model key; secrets redacted first)
 *   keysquid packages [--fix] [--post]                   find unsafe packages and move to safe versions (lock files only)
 *   keysquid import --from dotenv|infisical|doppler|vault  migrate secrets into Keysquid (through your agent)
 *   keysquid agent-vault run --bundle NAME [--ttl 60] [--label claude] -- claude
 *                                                       run an AI agent that can call the bundle's APIs and
 *                                                       MCP servers without ever holding their credentials
 *   keysquid agent-vault ca --proxy http://keysquid-agent:8788   print the proxy's local CA certificate
 *
 * Credentials: KEYSQUID_CLIENT_ID + KEYSQUID_CLIENT_SECRET (universal auth) or
 * KEYSQUID_TOKEN (token auth), plus KEYSQUID_AGENT_URL — environment first, then the
 * config file from `keysquid login`.
 */
import "@/lib/env-compat";
import { spawn, execFileSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { homedir, hostname } from "node:os";
import { join, relative, resolve } from "node:path";
import { scanText, type Finding } from "../src/lib/scan/rules";
import { parseDotenv } from "../src/lib/secrets/dotenv";
import { resolveOpRefs } from "../src/lib/secrets/op-refs";
import { REVIEW_HELP, runReview } from "./review";
import { PACKAGES_HELP, runPackages } from "./packages";

export const CLI_VERSION = "0.3.0";

type Config = { url?: string; clientId?: string; clientSecret?: string; token?: string };
type RepoConfig = { project?: string; env?: string; path?: string };

const CONFIG_DIR = process.env.KEYSQUID_CONFIG_DIR ?? join(homedir(), ".config", "keysquid");
const CONFIG_FILE = join(CONFIG_DIR, "config.json");

function die(msg: string, code = 1): never {
  process.stderr.write(`keysquid: ${msg}\n`);
  process.exit(code);
}

function parseArgs(argv: string[]) {
  const flags: Record<string, string | boolean> = {};
  const pos: string[] = [];
  let rest: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--") {
      rest = argv.slice(i + 1);
      break;
    }
    if (a.startsWith("--")) {
      const [k, v] = a.slice(2).split("=", 2);
      if (v !== undefined) flags[k!] = v;
      else if (argv[i + 1] && !argv[i + 1]!.startsWith("--")) flags[k!] = argv[++i]!;
      else flags[k!] = true;
    } else pos.push(a);
  }
  return { flags, pos, rest };
}

function readConfig(): Config {
  try {
    return JSON.parse(readFileSync(CONFIG_FILE, "utf8")) as Config;
  } catch {
    return {};
  }
}

function repoConfig(): RepoConfig {
  let dir = process.cwd();
  for (let i = 0; i < 20; i++) {
    const f = join(dir, ".keysquid.json");
    if (existsSync(f)) return JSON.parse(readFileSync(f, "utf8")) as RepoConfig;
    const up = resolve(dir, "..");
    if (up === dir) break;
    dir = up;
  }
  return {};
}

function creds(): Required<Pick<Config, "url">> & Config {
  const c = readConfig();
  const url = process.env.KEYSQUID_AGENT_URL ?? c.url;
  if (!url) die("set KEYSQUID_AGENT_URL or run `keysquid login --url http://your-agent:8787`");
  const u = new URL(url);
  if (u.protocol !== "https:" && !["localhost", "127.0.0.1", "::1"].includes(u.hostname) && !process.env.KEYSQUID_ALLOW_HTTP) {
    process.stderr.write(`keysquid: warning: ${u.origin} isn't https. Only use plain HTTP on a private network.\n`);
  }
  return {
    url,
    clientId: process.env.KEYSQUID_CLIENT_ID ?? c.clientId,
    clientSecret: process.env.KEYSQUID_CLIENT_SECRET ?? c.clientSecret,
    token: process.env.KEYSQUID_TOKEN ?? c.token,
  };
}

async function api<T>(url: string, init: RequestInit = {}): Promise<T> {
  const res = await fetch(url, { ...init, signal: AbortSignal.timeout(30_000) });
  const text = await res.text();
  let body: unknown = text;
  try {
    body = JSON.parse(text);
  } catch {
    /* dotenv */
  }
  if (!res.ok) die(((body as { error?: { message?: string } })?.error?.message ?? `request failed (${res.status})`) + ` [${res.status}]`);
  return body as T;
}

async function accessToken(): Promise<{ url: string; token: string }> {
  const c = creds();
  const login = c.token
    ? await api<{ accessToken: string }>(`${c.url}/v1/auth/token/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token: c.token }) })
    : c.clientId && c.clientSecret
      ? await api<{ accessToken: string }>(`${c.url}/v1/auth/universal/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ clientId: c.clientId, clientSecret: c.clientSecret }) })
      : die("no credentials: set KEYSQUID_CLIENT_ID and KEYSQUID_CLIENT_SECRET (or KEYSQUID_TOKEN), or run `keysquid login`");
  return { url: c.url, token: login.accessToken };
}

function target(flags: Record<string, string | boolean>) {
  const r = repoConfig();
  const project = String(flags.project ?? process.env.KEYSQUID_PROJECT ?? r.project ?? "");
  const env = String(flags.env ?? process.env.KEYSQUID_ENV ?? r.env ?? "");
  const path = String(flags.path ?? process.env.KEYSQUID_PATH ?? r.path ?? "/");
  if (!project || !env) die("say which secrets: --project <slug> --env <env> (or `keysquid init`)");
  return { project, env, path };
}

async function fetchSecrets(flags: Record<string, string | boolean>) {
  const { url, token } = await accessToken();
  const t = target(flags);
  const q = new URLSearchParams({ project: t.project, env: t.env, path: t.path, recursive: String(!!flags.recursive), expand: String(flags.expand !== "false"), imports: String(flags.imports !== "false") });
  const r = await api<{ secrets: { key: string; value: string; path: string }[]; warnings: string[] }>(`${url}/v1/secrets?${q}`, { headers: { authorization: `Bearer ${token}` } });
  for (const w of r.warnings ?? []) process.stderr.write(`keysquid: warning: ${w}\n`);
  // Migrating from 1Password: values that are op://vault/item/field references are read with `op read` (skip with --no-op).
  let secrets = r.secrets;
  if (flags.op !== false && flags["no-op"] !== true) {
    try {
      secrets = resolveOpRefs(r.secrets, (ref) => execFileSync("op", ["read", "--no-newline", ref], { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], timeout: 30_000 })).map((x, i) => ({ ...r.secrets[i]!, value: x.value }));
    } catch (e) {
      die((e as Error).message);
    }
  }
  return { ...t, secrets, url, token };
}

const quoteShell = (v: string) => `'${v.replace(/'/g, `'\\''`)}'`;
const quoteDotenv = (v: string) => (/^[A-Za-z0-9_./:@-]*$/.test(v) ? v : JSON.stringify(v));
const quoteYaml = (v: string) => JSON.stringify(v);

async function main() {
  const [cmd, ...argv] = process.argv.slice(2);
  const { flags, pos, rest } = parseArgs(argv);

  switch (cmd) {
    case "init": {
      const cfg: RepoConfig = { project: String(flags.project ?? ""), env: String(flags.env ?? "dev"), path: String(flags.path ?? "/") };
      if (!cfg.project) die("keysquid init --project <slug> [--env dev] [--path /]");
      writeFileSync(".keysquid.json", JSON.stringify(cfg, null, 2) + "\n");
      process.stdout.write("wrote .keysquid.json (no secrets in it, safe to commit)\n");
      return;
    }
    case "login": {
      const url = String(flags.url ?? process.env.KEYSQUID_AGENT_URL ?? "");
      if (!url) die("keysquid login --url http://your-agent:8787 [--client-id … --client-secret … | --token kwi_…]");
      const cfg: Config = { url: url.replace(/\/$/, "") };
      if (flags.token) cfg.token = String(flags.token);
      else {
        cfg.clientId = String(flags["client-id"] ?? process.env.KEYSQUID_CLIENT_ID ?? "");
        cfg.clientSecret = String(flags["client-secret"] ?? process.env.KEYSQUID_CLIENT_SECRET ?? "");
        if (!cfg.clientId || !cfg.clientSecret) die("pass --client-id and --client-secret (or --token)");
      }
      mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
      writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), { mode: 0o600 });
      chmodSync(CONFIG_FILE, 0o600);
      process.env.KEYSQUID_AGENT_URL = cfg.url;
      await accessToken();
      process.stdout.write(`logged in; credentials saved to ${CONFIG_FILE} (mode 600)\n`);
      return;
    }
    case "run": {
      if (!rest.length) die("keysquid run [--project …] [--env …] [--path …] -- <command> [args…]");
      const { secrets } = await fetchSecrets(flags);
      const env = { ...process.env };
      for (const s of secrets) if (!flags["preserve-env"] || env[s.key] === undefined) env[s.key] = s.value;
      for (const k of ["KEYSQUID_CLIENT_SECRET", "KEYSQUID_TOKEN"]) delete env[k];
      const child = spawn(rest[0]!, rest.slice(1), { stdio: "inherit", env });
      for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"] as const) process.on(sig, () => child.kill(sig));
      child.on("exit", (code, signal) => process.exit(code ?? (signal ? 128 : 1)));
      child.on("error", (e) => die(e.message));
      return;
    }
    case "export": {
      const { secrets } = await fetchSecrets(flags);
      const fmt = String(flags.format ?? "dotenv");
      const out =
        fmt === "json"
          ? JSON.stringify(Object.fromEntries(secrets.map((s) => [s.key, s.value])), null, 2)
          : fmt === "yaml"
            ? secrets.map((s) => `${s.key}: ${quoteYaml(s.value)}`).join("\n")
            : fmt === "shell"
              ? secrets.map((s) => `export ${s.key}=${quoteShell(s.value)}`).join("\n")
              : secrets.map((s) => `${s.key}=${quoteDotenv(s.value)}`).join("\n");
      if (flags.output) {
        writeFileSync(String(flags.output), out + "\n", { mode: 0o600 });
        process.stderr.write(`wrote ${secrets.length} secrets to ${flags.output} (mode 600). Don't commit it.\n`);
      } else process.stdout.write(out + "\n");
      return;
    }
    case "secrets": {
      const sub = pos[0] ?? "list";
      if (sub === "list") {
        const { secrets } = await fetchSecrets(flags);
        for (const s of secrets) process.stdout.write(`${s.path === "/" ? "" : s.path + "/"}${s.key}${flags.values ? `=${s.value}` : ""}\n`);
        return;
      }
      if (sub === "get") {
        const key = pos[1] ?? die("keysquid secrets get KEY");
        const { url, token } = await accessToken();
        const t = target(flags);
        const r = await api<{ secret: { value: string } }>(`${url}/v1/secrets/${encodeURIComponent(key)}?${new URLSearchParams(t)}`, { headers: { authorization: `Bearer ${token}` } });
        process.stdout.write(r.secret.value + (flags.raw ? "" : "\n"));
        return;
      }
      if (sub === "set") {
        const key = pos[1] ?? die("keysquid secrets set KEY VALUE   (VALUE \"-\" reads stdin)");
        let value = pos[2] ?? die("keysquid secrets set KEY VALUE   (VALUE \"-\" reads stdin)");
        if (value === "-") value = readFileSync(0, "utf8").replace(/\n$/, "");
        const { url, token } = await accessToken();
        const t = target(flags);
        const r = await api<{ version: number }>(`${url}/v1/secrets/${encodeURIComponent(key)}?${new URLSearchParams(t)}`, {
          method: "PUT",
          headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
          body: JSON.stringify({ value, comment: flags.comment ? String(flags.comment) : undefined }),
        });
        process.stdout.write(`${key} saved (version ${r.version})\n`);
        return;
      }
      die(`unknown subcommand: secrets ${sub}`);
    }
    case "review": {
      if (flags.help || pos[0] === "help") { process.stdout.write(`${REVIEW_HELP}\n`); return; }
      let code = 0;
      try { code = await runReview(flags); } catch (e) { die((e as Error).message); }
      process.exit(code);
    }
    case "packages": {
      if (flags.help || pos[0] === "help") { process.stdout.write(PACKAGES_HELP); return; }
      let code = 0;
      try { code = await runPackages(flags); } catch (e) { die((e as Error).message); }
      process.exit(code);
    }
    case "scan": {
      if (flags.help || flags.h || pos[0] === "help") {
        process.stdout.write(SCAN_HELP);
        return;
      }
      if (pos[0] === "install-hook") {
        const root = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8" }).trim();
        const hook = join(root, ".git", "hooks", "pre-commit");
        if (existsSync(hook) && !readFileSync(hook, "utf8").includes("keysquid scan")) die(`${hook} already exists; add \`keysquid scan --staged\` to it yourself`);
        writeFileSync(hook, "#!/bin/sh\n# Added by keysquid: blocks commits that contain secrets. Skip once with: git commit --no-verify\nif command -v keysquid >/dev/null 2>&1; then exec keysquid scan --staged; else exec npx --yes keysquid scan --staged; fi\n", { mode: 0o755 });
        process.stdout.write(`installed ${hook}\n`);
        return;
      }
      const report = !!flags.report;
      // "--report ./dir": the parser hands the folder to the flag; treat it as the folder.
      if (typeof flags.report === "string") pos.unshift(flags.report);
      const findings: (Finding & { file: string; commit?: string })[] = [];
      const push = (text: string, file: string, commit?: string) => { for (const x of scanText(text, { identify: report })) findings.push({ ...x, file, ...(commit ? { commit } : {}) }); };
      let source = "repo";
      if (flags.staged) {
        source = "staged";
        const files = execFileSync("git", ["diff", "--cached", "--name-only", "--diff-filter=ACM"], { encoding: "utf8" }).split("\n").filter(Boolean);
        for (const f of files) push(execFileSync("git", ["show", `:${f}`], { encoding: "utf8", maxBuffer: 20 * 1024 * 1024 }), f);
      } else if (flags.history) {
        // Every commit on every branch: a key deleted later is still in the history and still has to be rotated.
        source = "history";
        const max = Number(flags["max-commits"] ?? 5000);
        const shas = execFileSync("git", ["rev-list", "--all", `--max-count=${max}`], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\n").filter(Boolean);
        for (const sha of shas) {
          const diff = execFileSync("git", ["show", "--no-color", "--unified=0", "--format=", sha], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
          let file = "", added: string[] = [], lineNo = 0;
          const flush = () => { if (file && added.length) push(added.join("\n"), `${file}:~${lineNo}`, sha); added = []; };
          for (const l of diff.split("\n")) {
            if (l.startsWith("+++ ")) { flush(); file = l.slice(4).replace(/^b\//, ""); continue; }
            const h = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(l);
            if (h) { flush(); lineNo = Number(h[1]); continue; }
            if (l.startsWith("+") && !l.startsWith("+++")) added.push(l.slice(1));
          }
          flush();
        }
      } else if (flags.machine || flags["ai-configs"]) {
        // This computer: AI tools' MCP configs and credential files, plus .env files in your projects.
        source = flags.machine ? "machine" : "ai-config";
        const home = homedir();
        const known = [
          ".cursor/mcp.json", ".claude.json", ".claude/settings.json", ".codeium/windsurf/mcp_config.json", ".continue/config.json", ".continue/config.yaml",
          "Library/Application Support/Claude/claude_desktop_config.json", "AppData/Roaming/Claude/claude_desktop_config.json", ".config/Claude/claude_desktop_config.json",
          ".aws/credentials", ".npmrc", ".pypirc", ".netrc", ".docker/config.json", ".config/gh/hosts.yml", ".git-credentials",
        ].map((x) => join(home, x));
        for (const f of known) if (existsSync(f)) { try { push(readFileSync(f, "utf8"), f.replace(home, "~")); } catch { /* unreadable */ } }
        for (const x of [".cursor/mcp.json", ".vscode/mcp.json", ".mcp.json", ".claude/settings.local.json"]) { const f = resolve(x); if (existsSync(f)) push(readFileSync(f, "utf8"), relative(process.cwd(), f)); }
        if (flags.machine) {
          const given = [...(typeof flags.machine === "string" ? [flags.machine] : []), ...pos];
          const roots = given.length ? given.map((x) => resolve(x)) : [home];
          for (const root of roots) walkEnv(root, 0, (f) => { try { push(readFileSync(f, "utf8"), f.replace(home, "~")); } catch { /* unreadable */ } });
        }
      } else {
        const root = resolve(pos[0] ?? ".");
        walk(root, (file) => push(readFileSync(file, "utf8"), relative(process.cwd(), file)));
      }
      if (process.env.CI && source === "repo") source = "ci";
      if (flags.json) process.stdout.write(JSON.stringify(findings.map(({ hint: _h, fp: _f, ...f }) => f), null, 2) + "\n");
      else if (!findings.length) process.stdout.write("no secrets found\n");
      else {
        for (const f of findings) process.stdout.write(`${f.file}${f.file.includes(":~") ? "" : `:${f.line}:${f.column}`}${f.commit ? ` (${f.commit.slice(0, 8)})` : ""}  ${f.name}  ${f.redacted}\n`);
        process.stdout.write(`\n${findings.length} possible secret(s). Move them into Keysquid and rotate any that were committed. Add "keysquid:ignore" to a line to allow it.\n`);
      }
      if (report && findings.length) {
        // Only metadata: rule, place, the last 4 characters Keysquid already stores for its keys, and a one-way fingerprint.
        const key = process.env.KEYSQUID_LEAK_KEY ?? die("set KEYSQUID_LEAK_KEY (make a report key on keysquid.com/app/leaks)");
        const base = (process.env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, "");
        let repo = "";
        try { repo = execFileSync("git", ["rev-parse", "--show-toplevel"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim().split(/[\\/]/).pop() ?? ""; } catch { /* not a repo */ }
        const where = (f: (typeof findings)[number]) => (source === "machine" || source === "ai-config" ? `${hostname()}:${f.file}:${f.line}` : `${repo || "repo"}:${f.file.includes(":~") ? f.file : `${f.file}:${f.line}`}`);
        const body = { source, findings: findings.map((f) => ({ rule: f.rule, name: f.name, location: where(f), commit: f.commit, hint: f.hint, fp: f.fp })) };
        const r = await fetch(`${base}/api/leaks`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: JSON.stringify(body) });
        const j = (await r.json().catch(() => ({}))) as { error?: string; added?: number; matched?: number; rotating?: number };
        if (!r.ok) die(`report failed: ${j.error ?? r.status}`);
        process.stdout.write(`reported to Keysquid: ${j.added ?? 0} new, ${j.matched ?? 0} matched to keys Keysquid manages${j.rotating ? `, rotating ${j.rotating} now` : ""}\n`);
      }
      process.exit(findings.length ? 1 : 0);
    }
    case "import": {
      const from = String(flags.from ?? "");
      let rows: { key: string; value: string }[] = [];
      if (from === "dotenv") {
        rows = parseDotenv(readFileSync(String(flags.file ?? ".env"), "utf8"));
      } else if (from === "doppler") {
        const tok = process.env.DOPPLER_TOKEN ?? die("set DOPPLER_TOKEN (a service token for the config to import)");
        const q = new URLSearchParams({ format: "json", ...(flags["doppler-project"] ? { project: String(flags["doppler-project"]), config: String(flags["doppler-config"] ?? "") } : {}) });
        const data = await api<Record<string, string>>(`https://api.doppler.com/v3/configs/config/secrets/download?${q}`, { headers: { authorization: `Bearer ${tok}` } });
        rows = Object.entries(data).filter(([k]) => !k.startsWith("DOPPLER_")).map(([key, value]) => ({ key, value: String(value) }));
      } else if (from === "infisical") {
        const tok = process.env.INFISICAL_TOKEN ?? die("set INFISICAL_TOKEN (a machine identity access token)");
        const base = String(flags["infisical-url"] ?? "https://app.infisical.com").replace(/\/$/, "");
        const q = new URLSearchParams({ workspaceId: String(flags["infisical-project"] ?? die("--infisical-project <project id>")), environment: String(flags["infisical-env"] ?? "dev"), secretPath: String(flags["infisical-path"] ?? "/"), expandSecretReferences: "false" });
        const data = await api<{ secrets: { secretKey: string; secretValue: string }[] }>(`${base}/api/v3/secrets/raw?${q}`, { headers: { authorization: `Bearer ${tok}` } });
        rows = data.secrets.map((x) => ({ key: x.secretKey, value: x.secretValue }));
      } else if (from === "vault") {
        const addr = (process.env.VAULT_ADDR ?? die("set VAULT_ADDR and VAULT_TOKEN")).replace(/\/$/, "");
        const tok = process.env.VAULT_TOKEN ?? die("set VAULT_TOKEN");
        const [mount, ...rest] = String(flags["vault-path"] ?? die("--vault-path secret/app (KV v2 mount/path)")).split("/");
        const data = await api<{ data: { data: Record<string, string> } }>(`${addr}/v1/${mount}/data/${rest.join("/")}`, { headers: { "x-vault-token": tok } });
        rows = Object.entries(data.data.data).map(([key, value]) => ({ key, value: typeof value === "string" ? value : JSON.stringify(value) }));
      } else die("keysquid import --from dotenv|infisical|doppler|vault --project <slug> --env <env> [--path /]");
      const { url, token } = await accessToken();
      const t = target(flags);
      let n = 0;
      for (const r of rows) {
        if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(r.key)) {
          process.stderr.write(`keysquid: skipped "${r.key}" (not a valid key name)\n`);
          continue;
        }
        if (flags["dry-run"]) {
          process.stdout.write(`would import ${r.key}\n`);
          continue;
        }
        await api(`${url}/v1/secrets/${encodeURIComponent(r.key)}?${new URLSearchParams(t)}`, { method: "PUT", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify({ value: r.value, comment: `imported from ${from}` }) });
        n++;
      }
      process.stdout.write(`${flags["dry-run"] ? "checked" : "imported"} ${flags["dry-run"] ? rows.length : n} secret(s) into ${t.project}/${t.env}${t.path}\n`);
      return;
    }
    case "agent-vault": {
      const sub = pos[0];
      if (sub === "ca") {
        const proxy = String(flags.proxy ?? process.env.KEYSQUID_VAULT_URL ?? "");
        if (!proxy) die("pass --proxy http://your-agent:8788");
        process.stdout.write(await api<string>(new URL("/ca.pem", proxy).toString()));
        return;
      }
      if (sub !== "run") die("usage: keysquid agent-vault run --bundle NAME [--ttl 60] [--label NAME] -- COMMAND…");
      const bundle = String(flags.bundle ?? "");
      if (!bundle || bundle === "true") die("pass --bundle NAME (Keysquid → Agent Vault → Bundles)");
      if (!rest.length) die("give the command to run after --, e.g. -- claude");
      const { url, token } = await accessToken();
      const g = await api<{ sessionId: string; token: string; expiresAt: string; proxyUrl: string; caPem: string; bundle: string; env: Record<string, string> }>(`${url}/v1/vault/sessions`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
        body: JSON.stringify({ bundle, ttlMinutes: flags.ttl ? Number(flags.ttl) : undefined, label: String(flags.label ?? rest[0]!.split(/[\\/]/).pop() ?? "agent") }),
      });
      mkdirSync(CONFIG_DIR, { recursive: true, mode: 0o700 });
      const caFile = join(CONFIG_DIR, "agent-vault-ca.pem");
      writeFileSync(caFile, g.caPem, { mode: 0o644 });
      // Tools that replace the whole trust store (curl, Python, git) need the system CAs too.
      const systemBundle = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem", "/usr/local/etc/openssl/cert.pem", "/opt/homebrew/etc/openssl@3/cert.pem"].find((f) => existsSync(f));
      let fullBundle: string | null = null;
      if (systemBundle) {
        fullBundle = join(CONFIG_DIR, "agent-vault-bundle.pem");
        writeFileSync(fullBundle, readFileSync(systemBundle, "utf8").trimEnd() + "\n" + g.caPem, { mode: 0o644 });
      }
      const proxy = new URL(g.proxyUrl);
      proxy.username = "kw";
      proxy.password = g.token;
      const noProxy = ["localhost", "127.0.0.1", "::1", process.env.NO_PROXY, process.env.no_proxy].filter(Boolean).join(",");
      const env: NodeJS.ProcessEnv = {
        ...process.env,
        ...g.env,
        HTTPS_PROXY: proxy.toString(),
        HTTP_PROXY: proxy.toString(),
        https_proxy: proxy.toString(),
        http_proxy: proxy.toString(),
        NO_PROXY: noProxy,
        no_proxy: noProxy,
        NODE_EXTRA_CA_CERTS: caFile,
        NODE_USE_ENV_PROXY: "1",
        KEYSQUID_VAULT_SESSION: g.sessionId,
        ...(fullBundle ? { SSL_CERT_FILE: fullBundle, REQUESTS_CA_BUNDLE: fullBundle, CURL_CA_BUNDLE: fullBundle, GIT_SSL_CAINFO: fullBundle } : {}),
      };
      // Never let the real credentials leak in from this shell.
      delete env.KEYSQUID_CLIENT_SECRET;
      delete env.KEYSQUID_TOKEN;
      process.stderr.write(`keysquid: Agent Vault session for bundle “${g.bundle}” until ${new Date(g.expiresAt).toLocaleTimeString()}${Object.keys(g.env).length ? ` (placeholders: ${Object.keys(g.env).join(", ")})` : ""}\n`);
      if (!fullBundle) process.stderr.write("keysquid: no system CA bundle found; Node tools work, others may need the CA from `keysquid agent-vault ca`.\n");
      const child = spawn(rest[0]!, rest.slice(1), { stdio: "inherit", env, shell: process.platform === "win32" });
      const end = async (code: number) => {
        await fetch(`${url}/v1/vault/sessions/${g.sessionId}`, { method: "DELETE", headers: { authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(10_000) }).catch(() => {});
        process.exit(code);
      };
      for (const sig of ["SIGINT", "SIGTERM"] as const) process.on(sig, () => child.kill(sig));
      child.on("exit", (code) => void end(code ?? 1));
      child.on("error", (e) => {
        process.stderr.write(`keysquid: couldn't start ${rest[0]}: ${e.message}\n`);
        void end(127);
      });
      return;
    }
    case "version":
    case "--version":
      process.stdout.write(`keysquid ${CLI_VERSION}\n`);
      return;
    default:
      process.stdout.write(HELP);
      if (cmd && !["help", "--help", "-h"].includes(cmd)) process.exit(1);
  }
}

const HELP = `keysquid: keep API keys out of your code and rotate them.

Usage: keysquid <command> [options]

Commands
  scan [dir]               Find API keys and passwords in files (no account needed)
  scan --staged            Check only what you're about to commit
  scan install-hook        Block commits that contain keys (git pre-commit hook)
  review                   AI code review of this branch: security holes, leaked keys, real bugs
  packages                 Find packages with known holes; --fix moves to safe versions
  login                    Connect this computer to your Keysquid agent
  run -- <command>         Run a command with your secrets as environment variables
  export                   Print secrets for one environment
  secrets                  List, get or set secrets in a project
  import                   Bring a .env file into Keysquid
  version                  Show the version

Run "keysquid scan --help", "keysquid packages --help" or "keysquid review --help" for options. Docs: https://keysquid.com/docs
`;

const SCAN_HELP = `keysquid scan: find API keys, tokens and passwords before they reach GitHub.

Usage
  keysquid scan [dir]          Scan a folder (default: the current one)
  keysquid scan --staged       Scan only staged changes (for pre-commit)
  keysquid scan install-hook   Add a git pre-commit hook that runs "keysquid scan --staged"
  keysquid scan --json         Machine-readable output
  keysquid scan --history      Scan every commit on every branch (deleted keys are still in history)
  keysquid scan --ai-configs   Scan AI tools' MCP configs and credential files on this computer
  keysquid scan --machine [dir] Same, plus every .env file in your projects (default: your home folder)
  keysquid scan --report       Also send the findings to Keysquid (needs KEYSQUID_LEAK_KEY): each is matched
                               to the managed key it is, so you can rotate it in one click. Only metadata is
                               sent (rule, place, last 4 characters, a one-way fingerprint), never a value.

Exit code 1 when something is found, so CI and git hooks stop.
Found values are never printed in full. Add "keysquid:ignore" to a line to allow it.
`;

const SKIP_DIRS = new Set([".git", "node_modules", ".next", "dist", "build", "vendor", ".venv", "venv", "__pycache__", "target", ".terraform"]);
/** .env files under a folder (projects on this computer), a few levels deep, skipping dependency folders. */
function walkEnv(dir: string, depth: number, fn: (file: string) => void) {
  if (depth > 5) return;
  let names: string[];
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
      if (!SKIP_DIRS.has(name) && !/^(Library|AppData|\.cache|\.npm|\.cargo|\.rustup|\.local|\.Trash|Applications|Pictures|Music|Movies|snap)$/.test(name)) walkEnv(p, depth + 1, fn);
    } else if (st.isFile() && st.size < 512 * 1024 && /^\.env(\..+)?$/.test(name) && !/\.(example|sample|template)$/.test(name)) {
      fn(p);
    }
  }
}

function walk(dir: string, fn: (file: string) => void) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    let st;
    try {
      st = statSync(p);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      if (!SKIP_DIRS.has(name)) walk(p, fn);
    } else if (st.isFile() && st.size < 2 * 1024 * 1024 && !/\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tgz|woff2?|ttf|mp4|lock)$/i.test(name)) {
      fn(p);
    }
  }
}

main().catch((e) => die((e as Error).message));
