/**
 * The rules of the Keysquid MCP API, pure so they're easy to test:
 *
 *  - which tier each tool is in (read / change / approval);
 *  - what a machine identity may see and change (its grants, never more);
 *  - which rotating keys a rotate_all filter selects, and the dry-run plan.
 *
 * Nothing in here ever handles a secret value.
 */
import { envMatches, pathMatches } from "@/lib/secrets/paths";

export type Tier = "read" | "change" | "approval";

/**
 * read      runs freely (names and metadata only)
 * change    runs, audited with the machine identity as the actor
 * approval  never runs directly: creates a request a human approves with a passkey
 */
export const TOOL_TIERS = {
  overview: "read",
  list_projects: "read",
  list_secrets: "read",
  list_connections: "read",
  where_used: "read",
  audit_query: "read",
  check_request: "read",
  scan_for_secrets: "read",
  request_secret: "change",
  create_project: "change",
  reuse_connections: "change",
  set_schedule: "change",
  set_spend_cap: "change",
  add_sync: "change",
  import_env: "change",
  run_with_secrets: "change",
  start_agent_vault_session: "change",
  fix_leak: "change",
  rotate: "approval",
  rotate_all: "approval",
  kill: "approval",
  delete: "approval",
} as const satisfies Record<string, Tier>;

export type Grant = { projectId: string; env: string; path: string; permission: string };

/** What one machine identity may do, from its grants alone. */
export function scopeOf(grants: Grant[]) {
  const match = (g: Grant, projectId: string, env: string, path: string) => g.projectId === projectId && (env === "*" ? true : envMatches(g.env, env)) && (path === "*" ? true : pathMatches(g.path, path));
  return {
    projectIds: [...new Set(grants.map((g) => g.projectId))],
    canSee: (projectId: string) => grants.some((g) => g.projectId === projectId),
    canRead: (projectId: string, env: string, path: string) => grants.some((g) => match(g, projectId, env, path)),
    canWrite: (projectId: string, env: string, path: string) => grants.some((g) => g.permission === "write" && match(g, projectId, env, path)),
    /** Write access to the whole environment (every folder): needed for project-wide changes like a sync of "/". */
    canWriteEnv: (projectId: string, env: string) => grants.some((g) => g.permission === "write" && g.projectId === projectId && envMatches(g.env, env) && (g.path === "/**" || g.path === "*")),
    anyWrite: grants.some((g) => g.permission === "write"),
  };
}
export type Scope = ReturnType<typeof scopeOf>;

/** Where a rotating key is written inside Keysquid projects (via the Secrets Manager destination). */
export type KeyHome = { projectId: string; env: string; path: string; vars: string[];
  /** Not a Keysquid folder: the key goes to the platform place this project syncs to. */
  viaSync?: boolean };
export type KeyPlatform = { destinationId: string; platform: string; name: string; target: Record<string, string>; vars: string[]; redeploy: boolean };

/** A managed, rotating key, as the MCP API sees it: metadata only. */
export type KeyView = {
  id: string;
  name: string;
  provider: string;
  integrationId: string;
  status: string;
  enabled: boolean;
  intervalMinutes: number;
  graceMinutes: number;
  lastRotatedAt: Date | null;
  nextRotationAt: Date | null;
  createdAt: Date;
  homes: KeyHome[];
  platforms: KeyPlatform[];
};

export const keyVisible = (k: KeyView, s: Scope) => k.homes.some((h) => s.canRead(h.projectId, h.env, h.path));
export const keyWritable = (k: KeyView, s: Scope) => k.homes.some((h) => s.canWrite(h.projectId, h.env, h.path));

export type RotateFilter = {
  /** Project id (already resolved from a slug by the caller). */
  projectId?: string;
  env?: string;
  provider?: string;
  /** Only keys last rotated (or created, if never rotated) more than N days ago. */
  olderThanDays?: number;
  /** Key names or ids. */
  names?: string[];
  /** Explicitly every key this identity can see. */
  all?: boolean;
};

export type PlanItem = {
  id: string;
  name: string;
  provider: string;
  lastRotatedAt: string | null;
  ageDays: number;
  writesTo: string[];
};
export type RotationPlan = { mode: "rotate" | "kill"; items: PlanItem[]; skipped: { name: string; reason: string }[]; downtime: string };

const DAY = 86_400_000;

export function filterIsEmpty(f: RotateFilter) {
  return !f.all && !f.projectId && !f.env && !f.provider && f.olderThanDays === undefined && !(f.names && f.names.length);
}

/** Which visible keys a filter selects. Never selects a key outside the identity's grants. */
export function selectKeys(keys: KeyView[], s: Scope, f: RotateFilter, now = new Date()): { selected: KeyView[]; invisible: number } {
  if (filterIsEmpty(f)) throw new Error('Say which keys: a project, env, provider, older_than_days or names, or all: true for every key you can see.');
  const visible = keys.filter((k) => keyVisible(k, s));
  const names = f.names?.map((n) => n.toLowerCase());
  const selected = visible.filter((k) => {
    if (f.projectId && !k.homes.some((h) => h.projectId === f.projectId && (!f.env || h.env === f.env))) return false;
    if (f.env && !k.homes.some((h) => h.env === f.env)) return false;
    if (f.provider && k.provider.toLowerCase() !== f.provider.toLowerCase()) return false;
    if (names && !names.includes(k.name.toLowerCase()) && !names.includes(k.id) && !k.homes.some((h) => h.vars.some((v) => names.includes(v.toLowerCase())))) return false;
    if (f.olderThanDays !== undefined) {
      const since = (k.lastRotatedAt ?? k.createdAt).getTime();
      if (now.getTime() - since <= f.olderThanDays * DAY) return false;
    }
    return true;
  });
  return { selected, invisible: keys.length - visible.length };
}

export function describeHome(h: KeyHome, projectName: (id: string) => string) {
  return `${projectName(h.projectId)} ${h.env}:${h.path} as ${h.vars.join(", ") || "(unmapped)"}`;
}
export function describePlatform(p: KeyPlatform) {
  const where = Object.entries(p.target).map(([k, v]) => `${k}=${v}`).join(" ");
  return `${p.platform} “${p.name}”${where ? ` ${where}` : ""} as ${p.vars.join(", ") || "(unmapped)"}${p.redeploy ? " (redeploys)" : ""}`;
}

/** The dry run a human (and the AI) sees before anything is approved. */
export function rotationPlan(selected: KeyView[], mode: "rotate" | "kill", projectName: (id: string) => string, now = new Date()): RotationPlan {
  const items: PlanItem[] = [];
  const skipped: { name: string; reason: string }[] = [];
  for (const k of selected) {
    if (k.status === "rotating") {
      skipped.push({ name: k.name, reason: "already rotating" });
      continue;
    }
    if (!k.enabled && mode === "rotate") {
      skipped.push({ name: k.name, reason: "rotation is paused for this key (turn it back on first)" });
      continue;
    }
    items.push({
      id: k.id,
      name: k.name,
      provider: k.provider,
      lastRotatedAt: k.lastRotatedAt ? k.lastRotatedAt.toISOString() : null,
      ageDays: Math.floor((now.getTime() - (k.lastRotatedAt ?? k.createdAt).getTime()) / DAY),
      writesTo: [...k.homes.filter((h) => !h.viaSync).map((h) => describeHome(h, projectName)), ...k.platforms.map(describePlatform)],
    });
  }
  const downtime =
    mode === "kill"
      ? "The old key is revoked the moment the new one is live and written everywhere listed. Anything using the old key that isn't listed here stops working."
      : "None expected: the new key is written everywhere listed (and redeployed where set) before the old one is revoked after its grace period.";
  return { mode, items, skipped, downtime };
}

export function formatPlan(p: RotationPlan): string {
  const head = p.mode === "kill" ? "Emergency kill (revoke + replace)" : "Rotation";
  const lines = [`${head}: ${p.items.length} key(s)`];
  for (const i of p.items) {
    lines.push(`- ${i.name} (${i.provider}), last rotated ${i.lastRotatedAt ? `${i.ageDays} days ago` : "never"}`);
    for (const w of i.writesTo) lines.push(`    → ${w}`);
  }
  for (const s of p.skipped) lines.push(`- skipped ${s.name}: ${s.reason}`);
  lines.push(`Downtime: ${p.downtime}`);
  return lines.join("\n");
}

/** Interval in minutes, within the provider's range and the plan's minimum. */
export function clampSchedule(minutes: number, provider: { minIntervalMinutes?: number; maxIntervalMinutes?: number }, planMin: number) {
  if (!Number.isFinite(minutes) || minutes <= 0) throw new Error("interval must be a positive number");
  const lo = Math.max(provider.minIntervalMinutes ?? 60, planMin, 15);
  const hi = provider.maxIntervalMinutes ?? 60 * 24 * 30;
  if (lo > hi) throw new Error("This provider's keys need a shorter interval than your plan allows.");
  return { minutes: Math.min(Math.max(Math.round(minutes), lo), hi), clamped: minutes < lo || minutes > hi, lo, hi };
}

/** The provider's native spend-cap field, if it has one. */
export function spendCapField(limits: { fields: { key: string; label: string; type?: string }[] } | undefined): string | null {
  const f = limits?.fields.find((x) => x.type === "number" && /spend|limit|budget|cap|credit/i.test(`${x.key} ${x.label}`) && /usd|\$|spend|credit/i.test(x.label));
  return f?.key ?? null;
}

/**
 * reuse_connections: may this identity copy project `from`'s connections into
 * project `to`? It must be able to see `from` and write `to`'s environment.
 */
export function reuseAllowed(s: Scope, fromProjectId: string, toProjectId: string, toEnv: string): string | null {
  if (fromProjectId === toProjectId) return "Pick two different projects.";
  if (!s.canSee(fromProjectId)) return "This identity has no access to the source project.";
  if (!s.canWrite(toProjectId, toEnv, "/")) return `This identity can't write to ${toEnv} in the target project. Ask an admin to grant it write access (Identities).`;
  return null;
}

/** High-impact tools are dry runs unless the caller explicitly passes dry_run: false. */
export const wantsDryRun = (a: { dry_run?: unknown }) => a.dry_run !== false && a.dry_run !== "false";
