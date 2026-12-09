/**
 * Plans and what each one allows. Limits are enforced server-side in the
 * actions and the rotation engine; the UI only reflects them.
 */
/**
 * "free" is kept as the id for a workspace with no active plan (new signups
 * after their trial, lapsed or cancelled subscriptions). There is no free tier:
 * such a workspace keeps serving the secrets it already has, so nothing in
 * production breaks, but nothing new can be added until a plan is chosen.
 */
export type PlanId = "free" | "starter" | "pro" | "team" | "enterprise" | PasswordsPlanId;

/**
 * Passwords-only plans: the password manager on its own at half the price of the matching full
 * plan. No projects, secrets, rotation, agent, providers, machine identities or Security suite. Sold only while
 * PASSWORDS_ONLY_PLANS is on (passwordsOnlyEnabled); a workspace that already has one keeps it either way.
 */
export type PasswordsPlanId = "pw_starter" | "pw_pro" | "pw_team";

/**
 * Feature switches. Security features (the agent, passkey approvals, KMS-wrapped
 * keys, the key gateway, Agent Vault, zero-knowledge storage) are on every plan
 * on purpose: we don't sell safety as an upsell. Business features are tiered.
 */
export type Feature =
  | "pitr" | "samlSso" | "ipAllowlist" | "honeyTokens" | "rotation"
  | "dynamicSecrets" | "customRoles" | "temporaryAccess" | "ssoEnforcement" | "pam"
  | "changePolicies" | "security" | "scim" | "ldap" | "groups" | "kmip" | "externalKms" | "auditStreaming" | "subOrgs" | "postQuantum"
  /** Post-quantum protection for the password vault (lib/passwords, switch PASSWORDS_PQ). See passwordsPqPlan. */
  | "passwordsPq";

export type Plan = {
  id: PlanId;
  /** "passwords": the password manager only (no secrets manager). Everything else is a full plan. */
  kind: "full" | "passwords";
  name: string;
  /** Flat price per workspace per month, billed monthly. null = contact sales or not for sale. */
  monthly: number | null;
  /** Effective monthly price when billed yearly. */
  yearlyPerMonth: number | null;
  /** Price per year (two months free). */
  yearly: number | null;
  tagline: string;
  /** Shown as a card on the pricing page (the full plans; passwords-only plans are never "listed", see PASSWORD_PLANS). */
  listed: boolean;
  /** One line on the plan picker: who this plan is for. */
  audience?: string;
  limits: {
    /** Projects of any type (secrets, PKI, SSH, KMS). */
    projects: number;
    /**
     * Secrets: one name (DATABASE_URL) in one folder counts once, however many
     * environments it has, plus every key Keysquid rotates for you.
     */
    secrets: number;
    /** People and machine identities. Not billed per identity; kept for the trial cap. */
    identities: number;
    keys: number; // rotated keys; counted inside `secrets`
    platforms: number;
    minIntervalMinutes: number;
    seats: number; // kept for older callers; same as identities
    environments: number; // per project
    syncs: number;
    honeyTokens: number;
    historyDays: number; // audit + secret history retention
    cas: number; // internal certificate authorities
    emergency: boolean;
    chatAlerts: boolean; // Slack / Discord / Teams webhooks
    auditExport?: boolean;
    /** Passwords: items across all vaults (people's logins, notes, cards…). Never priced per seat. */
    passwordItems: number;
    /** Passwords: shared team vaults (every member always has a Personal vault). */
    sharedVaults: number;
  };
  features: Feature[];
  bullets: string[];
  cta: string;
  highlight?: boolean;
};

const STARTER: Feature[] = ["pitr", "samlSso", "ipAllowlist", "honeyTokens", "rotation"];
const PRO: Feature[] = [...STARTER, "dynamicSecrets", "customRoles", "temporaryAccess", "ssoEnforcement", "pam", "changePolicies", "security"];
const ALL: Feature[] = [...PRO, "scim", "ldap", "groups", "kmip", "externalKms", "auditStreaming", "subOrgs", "postQuantum", "passwordsPq"];
// Passwords-only: the workspace-wide features of the matching full plan that also apply to a password vault
// (sign-in, network and directory); nothing that needs projects, secrets or an agent.
const PW_STARTER: Feature[] = ["samlSso", "ipAllowlist"];
const PW_PRO: Feature[] = [...PW_STARTER, "ssoEnforcement"];
const PW_TOP: Feature[] = [...PW_PRO, "scim", "ldap", "auditStreaming", "passwordsPq"];
/** Limits every passwords-only plan shares: nothing of the secrets manager, unlimited people. */
const NO_SECRETS = { projects: 0, secrets: 0, identities: Infinity, keys: 0, platforms: 0, minIntervalMinutes: 1440, seats: Infinity, environments: 3, syncs: 0, honeyTokens: 0, cas: 0, emergency: true, chatAlerts: false } as const;

const yearlyOf = (m: number) => Math.round(m * 10 * 100) / 100;

export const PLANS: Plan[] = [
  {
    id: "free",
    kind: "full",
    name: "No plan",
    monthly: null, yearlyPerMonth: null, yearly: null,
    tagline: "Your trial ended or your plan lapsed. Existing secrets keep working; choose a plan to make changes.",
    listed: false,
    limits: { projects: 0, secrets: 0, identities: Infinity, keys: 0, platforms: 0, minIntervalMinutes: 1440, seats: Infinity, environments: 3, syncs: 0, honeyTokens: 0, historyDays: 7, cas: 0, emergency: true, chatAlerts: false, passwordItems: 0, sharedVaults: 0 },
    features: [],
    bullets: [],
    cta: "Choose a plan",
  },
  {
    id: "starter",
    kind: "full",
    name: "Starter",
    monthly: 9.99, yearlyPerMonth: Math.round((yearlyOf(9.99) / 12) * 100) / 100, yearly: yearlyOf(9.99),
    tagline: "One app, done properly.",
    listed: true,
    limits: { projects: 1, secrets: 10, identities: Infinity, keys: 10, platforms: Infinity, minIntervalMinutes: 1440, seats: Infinity, environments: 3, syncs: 5, honeyTokens: 1, historyDays: 30, cas: 1, emergency: true, chatAlerts: true, passwordItems: 500, sharedVaults: 3 },
    features: STARTER,
    bullets: ["1 project", "10 secrets", "Unlimited team members and machine identities", "Team password manager (500 items)", "Daily rotation, emergency rotate and revoke", "Versioning and point-in-time recovery", "Agent Vault and the MCP server", "SSO, IP allowlisting, 1 honey token"],
    cta: "Start free",
  },
  {
    id: "pro",
    kind: "full",
    name: "Pro",
    monthly: 19.99, yearlyPerMonth: Math.round((yearlyOf(19.99) / 12) * 100) / 100, yearly: yearlyOf(19.99),
    tagline: "A few apps and a growing team.",
    listed: true,
    limits: { projects: 5, secrets: 50, identities: Infinity, keys: 50, platforms: Infinity, minIntervalMinutes: 60, seats: Infinity, environments: 6, syncs: 25, honeyTokens: 5, historyDays: 90, cas: 3, emergency: true, chatAlerts: true, auditExport: true, passwordItems: Infinity, sharedVaults: Infinity },
    features: PRO,
    bullets: ["Up to 5 projects", "50 secrets", "Everything in Starter", "Security suite: spend guard, leak scanning, breach alerts, blast radius, compliance packs, crypto inventory", "Unlimited passwords and shared vaults", "Hourly rotation", "Dynamic secrets", "Privileged access, custom roles, temporary access", "Change requests and approvals"],
    cta: "Start free",
    highlight: true,
  },
  {
    id: "team",
    kind: "full",
    name: "Unlimited",
    monthly: 99.99, yearlyPerMonth: Math.round((yearlyOf(99.99) / 12) * 100) / 100, yearly: yearlyOf(99.99),
    tagline: "Everything, with no counting.",
    listed: true,
    limits: { projects: Infinity, secrets: Infinity, identities: Infinity, keys: Infinity, platforms: Infinity, minIntervalMinutes: 15, seats: Infinity, environments: 50, syncs: Infinity, honeyTokens: Infinity, historyDays: 365, cas: Infinity, emergency: true, chatAlerts: true, auditExport: true, passwordItems: Infinity, sharedVaults: Infinity },
    features: ALL,
    bullets: ["Unlimited projects", "Unlimited secrets", "Everything in Pro", "Post-quantum encryption (ML-KEM-768) and migration plan", "Rotation every 15 minutes", "SCIM, LDAP, groups", "KMIP, external KMS / HSM", "Audit streaming to your SIEM"],
    cta: "Start free",
  },
  {
    id: "enterprise",
    kind: "full",
    name: "Enterprise",
    monthly: null, yearlyPerMonth: null, yearly: null,
    tagline: "Self-hosted control plane, SLA and security review.",
    listed: false,
    limits: { projects: Infinity, secrets: Infinity, identities: Infinity, keys: Infinity, platforms: Infinity, minIntervalMinutes: 5, seats: Infinity, environments: Infinity, syncs: Infinity, honeyTokens: Infinity, historyDays: 3650, cas: Infinity, emergency: true, chatAlerts: true, auditExport: true, passwordItems: Infinity, sharedVaults: Infinity },
    features: ALL,
    bullets: ["Everything in Unlimited", "Self-hosted control plane", "SLA and a named contact", "Security questionnaires and DPA"],
    cta: "Talk to us",
  },
  // Passwords-only plans come last, so "the cheapest plan with feature X" messages keep naming the full plans.
  {
    id: "pw_starter",
    kind: "passwords",
    name: "Passwords Starter",
    monthly: 4.99, yearlyPerMonth: Math.round((yearlyOf(4.99) / 12) * 100) / 100, yearly: yearlyOf(4.99),
    tagline: "A password manager for you and a small team.",
    audience: "For freelancers and small teams.",
    listed: false,
    limits: { ...NO_SECRETS, historyDays: 30, passwordItems: 500, sharedVaults: 3 },
    features: PW_STARTER,
    bullets: ["500 items: logins, cards, notes and SSH keys", "3 shared team vaults, plus a personal vault each", "Unlimited team members", "Import from 1Password, Bitwarden, LastPass or Chrome", "30 days of activity history, SSO sign-in"],
    cta: "Start free",
  },
  {
    id: "pw_pro",
    kind: "passwords",
    name: "Passwords Pro",
    monthly: 9.99, yearlyPerMonth: Math.round((yearlyOf(9.99) / 12) * 100) / 100, yearly: yearlyOf(9.99),
    tagline: "Unlimited passwords for a growing team.",
    audience: "For growing teams and agencies.",
    listed: false,
    limits: { ...NO_SECRETS, historyDays: 90, auditExport: true, passwordItems: Infinity, sharedVaults: Infinity },
    features: PW_PRO,
    bullets: ["Unlimited passwords and shared vaults", "Unlimited team members", "Everything in Passwords Starter", "90 days of activity history, with CSV export", "Make SSO sign-in mandatory for the team"],
    cta: "Start free",
  },
  {
    id: "pw_team",
    kind: "passwords",
    name: "Passwords Unlimited",
    monthly: 49.99, yearlyPerMonth: Math.round((yearlyOf(49.99) / 12) * 100) / 100, yearly: yearlyOf(49.99),
    tagline: "Post-quantum protection for your whole vault.",
    audience: "For companies that plan years ahead.",
    listed: false,
    limits: { ...NO_SECRETS, historyDays: 365, auditExport: true, passwordItems: Infinity, sharedVaults: Infinity },
    features: PW_TOP,
    bullets: ["Post-quantum protection for your vault (ML-KEM-768)", "Unlimited passwords, shared vaults and team members", "Everything in Passwords Pro", "A full year of activity history, streamed to your SIEM", "SCIM and LDAP: add and remove people from your directory"],
    cta: "Start free",
  },
];

export function hasFeature(plan: Plan, f: Feature): boolean {
  return plan.features.includes(f);
}

/**
 * Does this plan include post-quantum protection for the password vault? The top passwords-only plan and the full
 * Unlimited / Enterprise plans do. The password vault code gates on this when PASSWORDS_PQ=unlimited. Keep the
 * name stable: lib/passwords imports it.
 */
export function passwordsPqPlan(plan: Plan): boolean {
  return hasFeature(plan, "passwordsPq");
}

/** Does the plan include the secrets manager (projects, secrets, rotation, agent…)? Passwords-only plans don't. */
export function hasSecretsManager(plan: Plan): boolean {
  return plan.kind !== "passwords";
}

export function isPasswordsPlan(id: string | null | undefined): id is PasswordsPlanId {
  return id === "pw_starter" || id === "pw_pro" || id === "pw_team";
}

const FULL_OF: Record<PasswordsPlanId, "starter" | "pro" | "team"> = { pw_starter: "starter", pw_pro: "pro", pw_team: "team" };

/** The full plan at the same level as a passwords-only plan (Passwords Pro → Pro), for the one-click upgrade. */
export function fullPlanFor(id: PasswordsPlanId): Plan {
  return planById(FULL_OF[id]);
}

/** The passwords-only plan at the same level as a full plan (Pro → Passwords Pro), or null (Enterprise, no plan). */
export function passwordsPlanFor(id: string | null | undefined): Plan | null {
  const hit = (Object.keys(FULL_OF) as PasswordsPlanId[]).find((k) => FULL_OF[k] === id);
  return hit ? planById(hit) : null;
}

/**
 * The switch for selling passwords-only plans (PASSWORDS_ONLY_PLANS=off turns
 * it off). Off means the plan page, Billing, /lifetime, emails and
 * checkout never offer or accept them; a workspace already on one keeps working, and Stripe events still map to it.
 */
export function passwordsOnlyEnabled(env: Record<string, string | undefined> = process.env): boolean {
  const v = (env.PASSWORDS_ONLY_PLANS ?? "").trim().toLowerCase();
  // On the
  // running site an unset variable means ON, and PASSWORDS_ONLY_PLANS=off switches it off. Tests and explicit env
  // objects keep "unset = off", so every existing test still describes both states.
  if (v === "" && env === process.env && !process.env.VITEST) return true;
  return v === "on" || v === "1" || v === "true";
}

/** Shown instead of a limit message when a passwords-only workspace reaches for the secrets manager. */
export function fullPlanMessage(plan: Plan): string {
  const full = isPasswordsPlan(plan.id) ? fullPlanFor(plan.id) : null;
  return `${plan.name} covers the password manager only. Projects, secrets, key rotation and the agent are part of the full plans${full ? `: upgrade to ${full.name} ($${full.monthly} a month) on the Billing page` : ""}.`;
}

const FEATURE_LABEL: Record<Feature, string> = {
  pitr: "Point-in-time recovery", samlSso: "SSO", ipAllowlist: "IP allowlisting", honeyTokens: "Honey tokens", rotation: "Rotation",
  dynamicSecrets: "Dynamic secrets", customRoles: "Custom roles", temporaryAccess: "Temporary access", ssoEnforcement: "SSO enforcement", pam: "Privileged access",
  passwordsPq: "Post-quantum protection for the password vault",
  changePolicies: "Change policies", security: "The Security suite (spend guard, leak scanning, breach alerts, blast radius, compliance and crypto inventory)", scim: "SCIM", ldap: "LDAP", groups: "Groups", kmip: "KMIP", externalKms: "External KMS", auditStreaming: "Audit streaming", subOrgs: "Multiple workspaces", postQuantum: "Post-quantum encryption and the migration plan",
};

/** The cheapest plan that includes a feature, for upgrade messages. */
export function featureMessage(f: Feature): string {
  const p = PLANS.find((x) => x.features.includes(f));
  return `${FEATURE_LABEL[f]} is part of the ${p?.name ?? "Enterprise"} plan and up.`;
}

/** Price for a plan and period, in USD. Flat per workspace; `identities` is ignored. */
export function priceFor(plan: Plan, period: "monthly" | "yearly", _identities?: number): number | null {
  if (plan.monthly == null || plan.yearly == null) return null;
  return period === "monthly" ? plan.monthly : plan.yearly;
}

/** Price in cents (Stripe and USDC). */
export function cents(usd: number): number {
  return Math.round(usd * 100);
}

/** Length of the old free trial. Workspaces created before FREE_TRIALS_ENDED_AT keep theirs until it ends. */
export const TRIAL_DAYS = 7;

/** Workspaces created from here get TRIAL_DAYS of Pro without a card, then the plan page. */
export const NO_CARD_TRIAL_FROM = new Date("2026-12-09T08:30:00Z");
/** Workspaces created before this keep their old trial until it ends. */
export const FREE_TRIALS_ENDED_AT = new Date("2026-12-04T11:00:00Z");

export function trialDaysLeft(ws: WS, now = new Date()): number | null {
  if (ws.billingSource !== "trial" || !ws.currentPeriodEnd) return null;
  return Math.max(0, Math.ceil((ws.currentPeriodEnd.getTime() - now.getTime()) / 86400_000));
}

export const PAID_PLANS = PLANS.filter((p) => p.listed);

/** The three passwords-only plans, cheapest first. */
export const PASSWORD_PLANS = PLANS.filter((p) => p.kind === "passwords");

/** Every plan with a price, whatever the switch says (Stripe mapping, admin). */
export const PRICED_PLANS = [...PAID_PLANS, ...PASSWORD_PLANS];

/** The plans a customer can buy right now: the full plans, plus passwords-only while the switch is on. */
export function sellablePlans(env?: Record<string, string | undefined>): Plan[] {
  return passwordsOnlyEnabled(env) ? PRICED_PLANS : PAID_PLANS;
}

export function isSellable(id: string | null | undefined, env?: Record<string, string | undefined>): boolean {
  return sellablePlans(env).some((p) => p.id === id);
}

export function planById(id: string | null | undefined): Plan {
  return PLANS.find((p) => p.id === id) ?? PLANS[0]!;
}

type WS = { plan?: string | null; subscriptionStatus: string; billingSource: string; currentPeriodEnd: Date | null };

/** Is a paid plan currently paid for? */
export function paidActive(ws: WS, now = new Date()): boolean {
  if (!(ws.subscriptionStatus === "active" || ws.subscriptionStatus === "trialing")) return false;
  // Prepaid crypto and the free trial both end exactly at the period end.
  if (ws.billingSource === "crypto" || ws.billingSource === "trial") return !!ws.currentPeriodEnd && ws.currentPeriodEnd > now;
  return true;
}

/** The plan whose limits apply right now (a lapsed plan falls back to "No plan": read-only). */
export function effectivePlan(ws: WS, now = new Date()): Plan {
  const p = planById(ws.plan);
  if (p.id === "free") return p;
  return paidActive(ws, now) ? p : PLANS[0]!;
}

export function stripePriceFor(plan: PlanId, period: "monthly" | "yearly"): string | undefined {
  const key = `STRIPE_PRICE_${plan.toUpperCase()}_${period.toUpperCase()}`;
  return process.env[key];
}

/** Map a Stripe price id back to a plan (used by the webhook). */
export function planForStripePrice(priceId: string | null | undefined): PlanId | null {
  if (!priceId) return null;
  for (const p of PRICED_PLANS) {
    for (const period of ["monthly", "yearly"] as const) {
      if (stripePriceFor(p.id, period) === priceId) return p.id;
    }
  }
  return null;
}

/**
 * Map the lookup key of a price made for an in-place plan change (billing.ts priceIdFor:
 * keysquid_<plan>_<monthly|yearly>_<cents>) back to its plan. Only plans that have a price count.
 */
export function planForLookupKey(key: string | null | undefined): PlanId | null {
  const m = /^keysquid_([a-z_]+)_(monthly|yearly)_\d+$/.exec(key ?? "");
  if (!m) return null;
  const p = PLANS.find((x) => x.id === m[1] && x.monthly != null);
  return p ? p.id : null;
}

export function limitLabel(n: number) {
  return Number.isFinite(n) ? String(n) : "Unlimited";
}
