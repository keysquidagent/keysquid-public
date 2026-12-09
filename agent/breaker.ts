import type { DestinationDefinition, ProviderDefinition } from "../src/integrations/types";

/**
 * Circuit breaker, enforced inside the agent. Rotation is predictable: so
 * many keys, so often. A burst far above that (a hijacked control plane
 * minting keys, a bug revoking everything, someone on the box looping writes)
 * trips the breaker for that kind of action: the agent stops it for the
 * cool-down, alerts you, and keeps your current keys working. Kinds trip
 * separately, so a burst of rotations can't block an urgent revoke.
 *
 *   KEYSQUID_MAX_CREATES_PER_HOUR   default 60   (0 = no limit)
 *   KEYSQUID_MAX_REVOKES_PER_HOUR   default 120
 *   KEYSQUID_MAX_WRITES_PER_HOUR    default 240  (variables written to platforms)
 *   KEYSQUID_BREAKER_COOLDOWN_MIN   default 60
 */
export type BreakerLimits = { createsPerHour: number; revokesPerHour: number; writesPerHour: number; cooldownMinutes: number };

export class BreakerOpen extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BreakerOpen";
  }
}

export function limitsFromEnv(env: NodeJS.ProcessEnv): BreakerLimits {
  const n = (k: string, d: number) => {
    const v = env[k];
    if (v === undefined || v === "") return d;
    const x = Number(v);
    if (!Number.isFinite(x) || x < 0) throw new Error(`${k} must be a number ≥ 0`);
    return x;
  };
  return {
    createsPerHour: n("KEYSQUID_MAX_CREATES_PER_HOUR", 60),
    revokesPerHour: n("KEYSQUID_MAX_REVOKES_PER_HOUR", 120),
    writesPerHour: n("KEYSQUID_MAX_WRITES_PER_HOUR", 240),
    cooldownMinutes: n("KEYSQUID_BREAKER_COOLDOWN_MIN", 60),
  };
}

type Kind = "create" | "revoke" | "write";

export function makeBreaker(limits: BreakerLimits, o: { now?: () => number; onTrip: (reason: string) => void }) {
  const now = o.now ?? Date.now;
  const seen: Record<Kind, number[]> = { create: [], revoke: [], write: [] };
  const cap: Record<Kind, number> = { create: limits.createsPerHour, revoke: limits.revokesPerHour, write: limits.writesPerHour };
  // Each kind trips on its own: a flood of creates (which anyone who can
  // schedule rotations could cause) must not stop you revoking a key.
  const openUntil: Record<Kind, number> = { create: 0, revoke: 0, write: 0 };
  const reason: Record<Kind, string | null> = { create: null, revoke: null, write: null };

  function gate(kind: Kind, count = 1) {
    const t = now();
    if (t < openUntil[kind]) throw new BreakerOpen(`Circuit breaker for key ${kind}s is open until ${new Date(openUntil[kind]).toISOString()} (${reason[kind]}). Nothing was changed.`);
    if (!cap[kind]) return;
    const w = seen[kind].filter((x) => t - x < 3_600_000);
    if (w.length + count > cap[kind]) {
      openUntil[kind] = t + limits.cooldownMinutes * 60_000;
      reason[kind] = `more than ${cap[kind]} key ${kind === "write" ? "writes" : kind + "s"} in an hour`;
      seen[kind] = w;
      o.onTrip(reason[kind]!);
      throw new BreakerOpen(`Circuit breaker tripped: ${reason[kind]}. The agent paused key ${kind}s for ${limits.cooldownMinutes} minutes.`);
    }
    for (let i = 0; i < count; i++) w.push(t);
    seen[kind] = w;
  }

  const providers = new Map<string, ProviderDefinition>();
  const destinations = new Map<string, DestinationDefinition>();

  return {
    gate,
    status: () => {
      const t = now();
      const open = (Object.keys(openUntil) as Kind[]).filter((k) => t < openUntil[k]).map((k) => reason[k]);
      return { ...limits, tripped: open.length ? open.join("; ") : null };
    },
    provider(def: ProviderDefinition | undefined): ProviderDefinition | undefined {
      if (!def) return def;
      let w = providers.get(def.id);
      if (!w) {
        w = {
          ...def,
          create: async (ctx) => {
            gate("create");
            return def.create(ctx);
          },
          revoke: async (ctx, v) => {
            gate("revoke");
            return def.revoke(ctx, v);
          },
        };
        providers.set(def.id, w);
      }
      return w;
    },
    destination(def: DestinationDefinition | undefined): DestinationDefinition | undefined {
      if (!def) return def;
      let w = destinations.get(def.id);
      if (!w) {
        w = {
          ...def,
          setVariables: async (ctx, target, vars, opts) => {
            gate("write", Math.max(1, Object.keys(vars).length));
            return def.setVariables(ctx, target, vars, opts);
          },
        };
        destinations.set(def.id, w);
      }
      return w;
    },
  };
}
