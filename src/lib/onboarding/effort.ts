import type { DetectRule } from "@/integrations/detect/types";
import type { Field } from "@/integrations/types";

/**
 * How much work a service will be to put on autopilot, from what's already
 * stored. Browser-safe: used for the effort label on each tile, the default
 * selection (the easy ones only) and the Connect card's path.
 */
/** "already": the workspace has a working connection for this provider, so there is nothing to do. */
export type Effort = "already" | "1 click" | "1 paste" | "reminders" | "advanced";

type Prov = { mode: "automatic" | "assisted"; connectFields: Field[]; secretFields: Field[] };
type It = { var: string; service: string | null; kvSecretId: string | null; stored: string };

export type AgentFill = { map: { kvSecretId: string; var: string; fields: string[] }[]; config: { kvSecretId: string; var: string; field: string }[] };

const storedVar = (items: It[], name: RegExp) => items.find((i) => name.test(i.var) && i.kvSecretId && i.stored === "stored");

/** Everything the agent needs to build the connection from stored keys alone, or null. */
export function selfConnectPlan(rule: DetectRule | undefined, group: It[], items: It[]): AgentFill | null {
  const sc = rule?.selfConnect;
  if (!sc) return null;
  if (sc.services && !group.some((i) => i.service && sc.services!.includes(i.service))) return null;
  const map: AgentFill["map"] = [];
  for (const m of sc.map) {
    const it = storedVar(items, m.name);
    if (!it) return null;
    map.push({ kvSecretId: it.kvSecretId!, var: it.var, fields: m.fields });
  }
  const config: AgentFill["config"] = [];
  for (const c of sc.config ?? []) {
    const it = storedVar(items, c.name);
    if (it) config.push({ kvSecretId: it.kvSecretId!, var: it.var, field: c.field });
  }
  return { map, config };
}

/**
 * The plan would make the app's OWN key (RESEND_API_KEY, TWILIO_AUTH_TOKEN, a
 * Neon DATABASE_URL…) Keysquid's admin key for the provider, as opposed to a
 * dedicated admin key the app happens to have (OPENAI_ADMIN_KEY). Setup never
 * does that silently: it asks, and recommends a separate key. Returns the
 * variable names that would be reused.
 */
export function reusedAppKeys(plan: AgentFill | null, group: { var: string; companion?: boolean }[]): string[] {
  if (!plan) return [];
  const own = new Set(group.filter((i) => !i.companion).map((i) => i.var));
  return [...new Set(plan.map.map((m) => m.var).filter((v) => own.has(v)))];
}

/** Connect fields the agent can fill from stored keys while the user pastes the rest. */
export function prefillPlan(rule: DetectRule | undefined, provider: Prov, items: It[]): AgentFill {
  const out: AgentFill = { map: [], config: [] };
  for (const p of rule?.prefill ?? []) {
    const it = storedVar(items, p.name);
    const f = provider.connectFields.find((x) => x.key === p.field);
    if (!it || !f) continue;
    if (f.secret) out.map.push({ kvSecretId: it.kvSecretId!, var: it.var, fields: [f.key] });
    else out.config.push({ kvSecretId: it.kvSecretId!, var: it.var, field: f.key });
  }
  return out;
}

export function effortOf(rule: DetectRule | undefined, provider: Prov, group: It[], items: It[], connected = false): Effort {
  if (connected) return "already";
  if (provider.mode === "assisted") return "reminders";
  if (selfConnectPlan(rule, group, items)) return "1 click";
  if (rule?.advanced) return "advanced";
  const filled = new Set([...prefillPlan(rule, provider, items).map.flatMap((m) => m.fields), ...prefillPlan(rule, provider, items).config.map((c) => c.field)]);
  // One pasted credential, plus at most one short setting (e.g. OpenAI's project ID), still counts as "1 paste".
  const pastes = provider.connectFields.filter((f) => f.required && f.secret && !filled.has(f.key)).length;
  const inputs = provider.connectFields.filter((f) => f.required && !f.secret && !filled.has(f.key)).length + provider.secretFields.filter((f) => f.required).length;
  return pastes <= 1 && inputs <= 1 ? "1 paste" : "advanced";
}

/** Rough minutes, for "About N minutes". */
export const EFFORT_MINUTES: Record<Effort, number> = { already: 0, "1 click": 0.5, "1 paste": 1.5, reminders: 0.5, advanced: 5 };

/** Context the browser seals pasted fields under for the agent's adopt_credential job (bound to the new connection's id). */
export const adoptContext = (recordId: string) => `adopt:${recordId}:credential`;
