/**
 * Destination allowlist, enforced inside the agent. Even a fully compromised
 * Keysquid control plane can't make your agent write a rotated key, or send a
 * platform credential, anywhere you haven't listed.
 *
 *   KEYSQUID_ALLOW="railway:projectId=abc123,vault:address=https://vault.corp:8200&path=apps/api,vercel:projectId=prj_9"
 *
 * Each rule is `platform` (anything on that platform) or
 * `platform:field=value[&field=value]`. A field is matched against the
 * platform connection's settings first (address, accountId, projectId…, which
 * are sealed together with the credential, so nobody else can change them),
 * or, for target fields, against the target a key is written to.
 * Unset = "learned" (see learnedAllowlist) unless approvers are pinned;
 * KEYSQUID_ALLOW=* = allow all (logged, flagged in the dashboard).
 *
 * Prefer fields that identify YOUR account or host (projectId, accountId,
 * address). A name-only rule like `doppler:project=api` can be satisfied by
 * anyone's Doppler account with a project called "api".
 */
export type Rule = { platform: string; match: Record<string, string> };

export function parseAllowlist(raw: string | undefined): Rule[] | null {
  if (!raw || !raw.trim() || raw.trim() === "*") return null;
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((r) => {
      const i = r.indexOf(":");
      const platform = (i < 0 ? r : r.slice(0, i)).trim().toLowerCase();
      const cond = i < 0 ? null : r.slice(i + 1);
      if (!/^[a-z0-9-]+$/.test(platform)) throw new Error(`KEYSQUID_ALLOW: "${r}" doesn't start with a platform id`);
      const match: Record<string, string> = {};
      if (cond !== null) {
        const parts = cond.split("&").map((p) => p.trim());
        if (!parts.length || parts.some((p) => !p)) throw new Error(`KEYSQUID_ALLOW: "${r}" has an empty condition`);
        for (const kv of parts) {
          const eq = kv.indexOf("=");
          if (eq <= 0 || eq === kv.length - 1) throw new Error(`KEYSQUID_ALLOW: "${kv}" in "${r}" must be field=value`);
          match[kv.slice(0, eq).trim()] = kv.slice(eq + 1).trim();
        }
      }
      return { platform, match };
    });
}

/**
 * Which of a platform's fields are connection settings (sealed with the
 * credential) and which are write targets (chosen by the control plane). From
 * the platform definition; see index.ts.
 */
export type FieldKinds = { connect: string[]; target: string[] };

/**
 * A rule field that names a connection setting is matched ONLY against the
 * sealed connection config: never against the target, which the control plane
 * controls (an attacker could seal their own token with no such setting and put
 * the allowed value in the target). Target fields match the target. A field
 * that's neither is matched against the sealed config only.
 * Without `kinds` (older callers) the pre-0.4 lookup is kept.
 */
const fieldValue = (k: string, config: Record<string, string>, target: Record<string, string>, kinds?: FieldKinds): string | undefined => {
  const own = (o: Record<string, string>) => (Object.prototype.hasOwnProperty.call(o, k) ? o[k] : undefined);
  if (!kinds) return own(config) ?? own(target);
  if (kinds.target.includes(k) && !kinds.connect.includes(k)) return own(target);
  return own(config);
};

/** null = allowed; otherwise the reason it was refused. */
export function checkAllowed(rules: Rule[] | null, platform: string, target: Record<string, string>, config: Record<string, string>, kinds?: FieldKinds): string | null {
  if (!rules) return null;
  const ok = rules.some((r) => r.platform === platform.toLowerCase() && Object.entries(r.match).every(([k, v]) => fieldValue(k, config, target, kinds) === v));
  return ok ? null : `refused by this agent's KEYSQUID_ALLOW list (${platform} ${Object.entries(target).map(([k, v]) => `${k}=${v}`).join(" ")})`;
}

/**
 * Before a platform credential is used at all (validate / discover): only the
 * connection settings matter, so target-only conditions are ignored, but a
 * condition on a setting must match, and a setting the rule names must be
 * present in the sealed config (with `kinds`).
 */
export function checkConnection(rules: Rule[] | null, platform: string, config: Record<string, string>, kinds?: FieldKinds): string | null {
  if (!rules) return null;
  const has = (k: string) => Object.prototype.hasOwnProperty.call(config, k);
  const targetOnly = (k: string) => !!kinds && kinds.target.includes(k) && !kinds.connect.includes(k);
  const ok = rules.some((r) => r.platform === platform.toLowerCase() && Object.entries(r.match).every(([k, v]) => (kinds ? targetOnly(k) || (has(k) && config[k] === v) : !has(k) || config[k] === v)));
  return ok ? null : `refused by this agent's KEYSQUID_ALLOW list (${platform} connection settings don't match)`;
}

/** A rule for KEYSQUID_ALLOW that would allow exactly this write. */
export function ruleFor(platform: string, target: Record<string, string>, config: Record<string, string>, kinds?: FieldKinds): string {
  const parts: string[] = [];
  const safe = (v: string) => v && v.length < 120 && !/[,&=\s]/.test(v);
  for (const [k, v] of Object.entries(config)) if ((!kinds || kinds.connect.includes(k)) && safe(v)) parts.push(`${k}=${v}`);
  for (const [k, v] of Object.entries(target)) if ((!kinds || kinds.target.includes(k)) && safe(v) && !parts.some((p) => p.startsWith(`${k}=`))) parts.push(`${k}=${v}`);
  return parts.length ? `${platform}:${parts.join("&")}` : platform;
}

/**
 * Default allowlist when KEYSQUID_ALLOW is unset and no approver is pinned
 * (agent 0.4+): "learned". During a learning window after this agent first
 * runs it (default 72h), every write target it uses is remembered in its own
 * state file. After the window, a write to any new (platform, sealed
 * connection settings, target) is refused until you add it to KEYSQUID_ALLOW
 * or turn on passkey approvals. The control plane can't add destinations
 * behind your back once the window is over.
 */
export type LearnedStore = { get(key: string): number | undefined; set(key: string, value: number): void };

export function learnedAllowlist(o: { store: LearnedStore; now: () => number; learnHours: number; hash: (s: string) => string; canonical: (v: unknown) => string }) {
  const started = o.store.get("allow-window");
  const start = started ?? o.now();
  if (started === undefined) o.store.set("allow-window", start);
  const windowEnds = start + o.learnHours * 3600_000;
  return {
    windowEnds,
    check(platform: string, target: Record<string, string>, config: Record<string, string>, kinds?: FieldKinds): string | null {
      const key = `allow:${o.hash(o.canonical({ p: platform.toLowerCase(), c: config, t: target })).slice(0, 32)}`;
      if (o.store.get(key) !== undefined) return null;
      if (o.now() < windowEnds) {
        o.store.set(key, o.now());
        return null;
      }
      return `refused: ${platform} ${Object.entries(target).map(([k, v]) => `${k}=${v}`).join(" ")} is a new write target, and this agent only writes where it wrote during its learning window. Add ${ruleFor(platform, target, config, kinds)} to KEYSQUID_ALLOW (Keysquid → Agent builds the full value), or turn on passkey approvals.`;
    },
  };
}
