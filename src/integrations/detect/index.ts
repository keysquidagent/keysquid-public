import type { Detection, DetectRule } from "./types";
import { classifyVar, isSettingName } from "./settings";
import { openai } from "./rules/openai";
import { anthropic } from "./rules/anthropic";
import { openrouter } from "./rules/openrouter";
import { gemini } from "./rules/gemini";
import { pinecone } from "./rules/pinecone";
import { awsIam } from "./rules/aws-iam";
import { cloudflare } from "./rules/cloudflare";
import { githubApp } from "./rules/github-app";
import { supabase } from "./rules/supabase";
import { postgres } from "./rules/postgres";
import { mongodbAtlas } from "./rules/mongodb-atlas";
import { mongodbCredentials } from "./rules/mongodb-credentials";
import { mysqlCredentials } from "./rules/mysql-credentials";
import { redisCredentials } from "./rules/redis-credentials";
import { mssqlCredentials } from "./rules/mssql-credentials";
import { oracledbCredentials } from "./rules/oracledb-credentials";
import { ldapPassword } from "./rules/ldap-password";
import { twilio } from "./rules/twilio";
import { sendgrid } from "./rules/sendgrid";
import { resend } from "./rules/resend";
import { linkedin, xBearer } from "./rules/social";
import { mailgun } from "./rules/mailgun";
import { datadog } from "./rules/datadog";
import { datadogApplicationKey } from "./rules/datadog-application-key";
import { alchemy } from "./rules/alchemy";
import { quicknode } from "./rules/quicknode";
import { stripe } from "./rules/stripe";
import { fireworks } from "./rules/fireworks-api-key";
import { litellm } from "./rules/litellm-api-key";
import { gcpServiceAccountKey } from "./rules/gcp-service-account-key";
import { cloudflareR2 } from "./rules/cloudflare-r2-access-key";
import { databricks } from "./rules/databricks-service-principal-secret";
import { convex } from "./rules/convex-access-key";
import { dbt } from "./rules/dbt-service-token";
import { auth0 } from "./rules/auth0-client-secret";
import { azure } from "./rules/azure-client-secret";
import { okta } from "./rules/okta-client-secret";
import { salesforce } from "./rules/salesforce";
import { snowflake } from "./rules/snowflake-user-key-pair";
import { services } from "./rules/services";

export type { Detection, DetectKind, DetectRule } from "./types";
export { classifyVar, countsAsSecret, isReference, isSecretName, isSettingName } from "./settings";

/**
 * Most specific first: the first rule whose value pattern matches wins, so
 * Atlas (mongodb.net) comes before self-managed MongoDB, Anthropic and
 * OpenRouter before OpenAI's generic legacy pattern, and so on.
 */
export const DETECT_RULES: DetectRule[] = [
  anthropic, openrouter, openai, gemini, gcpServiceAccountKey, fireworks, litellm, pinecone,
  awsIam, cloudflareR2, cloudflare, githubApp, supabase,
  mongodbAtlas, mongodbCredentials, postgres, mysqlCredentials, redisCredentials, mssqlCredentials, oracledbCredentials, ldapPassword,
  twilio, sendgrid, resend, mailgun, datadogApplicationKey, datadog,
  alchemy, quicknode, stripe,
  databricks, convex, dbt, auth0, azure, okta, salesforce, snowflake,
  linkedin, xBearer,
  ...services,
];

export function ruleById(id: string | null | undefined): DetectRule | undefined {
  return id ? DETECT_RULES.find((r) => r.id === id) : undefined;
}

export function entropy(s: string): number {
  const f = new Map<string, number>();
  for (const ch of s) f.set(ch, (f.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Values that are obviously not real credentials (examples, templates, masks). */
export const PLACEHOLDER = /^(?:(?:x+|\*+|•+|0+|\.\.\.|…)$|your[_-]|changeme|change[_-]me|example|placeholder|dummy|replace[_-]?me|<.*>|\$\{.*\}|xxx)/i;
/** Values that are public by design (publishable keys): stored as settings, never rotated. */
const PUBLIC_VALUE = /^(?:pk_(?:live|test)_|sb_publishable_)/;

const SECRET_NAME = /(KEY|SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|PRIVATE|CREDENTIAL|AUTH|DSN|SALT|SIGNING|WEBHOOK|COOKIE|SESSION)/;
/**
 * Names that always mean a credential, whatever the value looks like: a dummy or
 * template value in OPENAI_API_KEY / STRIPE_SECRET_KEY is still filed as a
 * secret (stored as one, counted as one), never as a plain setting. Only a value
 * that is public by design (pk_live_…, see PUBLIC_VALUE) is an exception.
 */
export const ALWAYS_SECRET_NAME = /(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|DSN|DATABASE_URL)$/i;
const URL_WITH_PASSWORD = /^[a-z][a-z0-9+.-]*:\/\/[^:/@\s]*:[^@\s]+@/i;

const ANCHORED = new WeakMap<RegExp, RegExp>();
/** The whole value matches the pattern (anchored, so long hostile values can't make it scan every offset). */
function fullMatch(re: RegExp, value: string): boolean {
  let a = ANCHORED.get(re);
  if (!a) {
    a = new RegExp(`^(?:${re.source})$`, re.flags.replace(/[gy]/g, ""));
    ANCHORED.set(re, a);
  }
  const m = a.exec(value);
  if (!m) return false;
  return (m[1] ?? m[0]) === value;
}

/** Filler inside an otherwise real-looking key: sk-proj-XXXX…, AWS's documented …EXAMPLE… keys, masks. */
const FILLER = /(x{6,}|X{6,}|\*{4,}|•{3,}|EXAMPLE|\.{3}|…|0{8,})/;
/** Local or template connection strings (postgres://user:password@localhost…): nothing to rotate. */
const LOCAL_URL = /^[a-z][a-z0-9+.-]*:\/\/[^:/@\s]*:(?:password|pass|postgres|secret|changeme|PASSWORD)?@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|host|HOST|\[::1\])(?:[:/?#]|$)|^[a-z][a-z0-9+.-]*:\/\/[^/@\s]*@(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?:[:/?#]|$)/i;
/** Values longer than this skip the value patterns (except PEM and JSON keys). */
const MAX_PATTERN_LEN = 8192;

function outputFor(rule: DetectRule, name: string): string | null {
  return rule.outputs?.find((o) => o.name.test(name))?.output ?? null;
}

const svcOf = (r: DetectRule) => ({ name: r.service.name, color: r.service.color, icon: r.service.icon ?? r.providerId ?? r.id });

/**
 * "…" plus the last four characters. Only for values that matched a known key
 * format and are long enough (24+ characters, i.e. at least ~20 random ones
 * after any prefix) that four characters give little away. Never for
 * connection strings, JSON or PEM (see DetectRule.noHint).
 */
export function hintOf(value: string): string | null {
  const tail = value.slice(-4);
  return /^[A-Za-z0-9_-]{4}$/.test(tail) && value.length >= 24 ? `…${tail}` : null;
}

/** Rules whose value pattern matches an identifier, not a secret (AWS access key IDs, Twilio key SIDs). */
const ID_RULES = new Set(["aws-iam", "twilio"]);

/**
 * Does this look like a key rather than a key's ID? Used to refuse a key pasted
 * into "ID of the old key" (that field isn't sealed). Hex strings and UUIDs
 * pass: that's what IDs usually look like.
 */
export function looksLikeKey(raw: string): boolean {
  const v = raw.trim();
  if (!v) return false;
  for (const r of DETECT_RULES) {
    if (ID_RULES.has(r.id)) continue;
    if (r.values?.some((re) => fullMatch(re, v))) return true;
  }
  if (/^[0-9a-f-]+$/i.test(v)) return false;
  return v.length >= 24 && entropy(v) >= 3.5;
}

/** The shape every provider key ID fits (and no key value of interest needs). */
export const KEY_ID_RE = /^[A-Za-z0-9_.:\-\/]{1,120}$/;

function looksSecret(value: string, minLength = 16, minEntropy = 3): boolean {
  return value.length >= minLength && entropy(value) >= minEntropy;
}

/**
 * Recognise one variable. `value` is null when the platform won't reveal it
 * (names only): then only the name decides. The result never contains the
 * value, only labels and at most a four-character hint.
 */
export function detect(name: string, rawValue: string | null): Detection {
  const base = { var: name, ruleId: null, providerId: null, service: null, hint: null, output: null, companion: false } as const;
  const value = rawValue === null ? null : rawValue.trim();
  const placeholder =
    value !== null &&
    (value === "" || PLACEHOLDER.test(value) || FILLER.test(value) || LOCAL_URL.test(value) || (value.length >= 12 && !/^-----BEGIN|^\{/.test(value) && entropy(value.replace(/^[A-Za-z]+[-_]/, "")) < 2));

  // 1. A known key format, by value.
  if (value && !placeholder) {
    for (const r of DETECT_RULES) {
      if (value.length > MAX_PATTERN_LEN && r.id !== "private-key" && r.id !== "gcp-service-account-key") continue;
      if (r.values?.some((re) => fullMatch(re, value))) {
        const hint = r.noHint || r.id === "private-key" ? null : hintOf(value);
        const service = r.hosts?.find((h) => h.re.test(value))?.service ?? svcOf(r);
        // An admin key that belongs to the service (OPENAI_ADMIN_KEY) is used to connect it, never overwritten by a rotation.
        if (r.companions?.some((c) => c.name.test(name))) return { ...base, kind: "key", ruleId: r.id, providerId: r.providerId, service, confidence: "value", hint, companion: true };
        return { ...base, kind: "key", ruleId: r.id, providerId: r.providerId, service, confidence: "value", hint, output: outputFor(r, name) };
      }
    }
  }
  // 2. A known variable name.
  for (const r of DETECT_RULES) {
    if (r.companions?.some((c) => c.name.test(name))) {
      return { ...base, kind: (SECRET_NAME.test(name) && !/(_ID|_SID|_URL|_HOST|_DOMAIN|_SITE|_REGION|_DN)$/.test(name)) || ALWAYS_SECRET_NAME.test(name) ? "key" : "setting", ruleId: r.id, providerId: r.providerId, service: svcOf(r), confidence: "name", companion: true };
    }
    if (!r.names?.some((re) => re.test(name))) continue;
    if (value === null) return { ...base, kind: "key", ruleId: r.id, providerId: r.providerId, service: svcOf(r), confidence: "name", output: outputFor(r, name) };
    if (placeholder) break;
    // A URL with no password (redis://localhost:6379) has nothing to rotate.
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value) && !URL_WITH_PASSWORD.test(value)) continue;
    // Named like the service's key and random enough to be one.
    if (URL_WITH_PASSWORD.test(value) || looksSecret(value, r.minLength ?? 16, r.entropy ?? 3)) {
      return { ...base, kind: "key", ruleId: r.id, providerId: r.providerId, service: r.hosts?.find((h) => h.re.test(value))?.service ?? svcOf(r), confidence: "name", output: outputFor(r, name) };
    }
  }
  // 3. Plain settings by name, and publishable keys.
  if (value && PUBLIC_VALUE.test(value)) return { ...base, kind: "setting", confidence: "value" };
  if (ALWAYS_SECRET_NAME.test(name)) return { ...base, kind: "unknown", confidence: "none" };
  if (isSettingName(name) && (value === null || classifyVar(name, value) === "setting")) return { ...base, kind: "setting", confidence: "none" };
  if (placeholder) return { ...base, kind: "setting", confidence: "none" };
  // 4. Anything else that looks secret is stored as an unknown secret.
  if (value === null) return { ...base, kind: SECRET_NAME.test(name) ? "unknown" : "setting", confidence: "none" };
  // Everything else: a credential by its name or its shape (user:pass@ URLs, PEM, JWTs, long random strings), else a plain setting.
  if (URL_WITH_PASSWORD.test(value) || (SECRET_NAME.test(name) && value.length >= 8) || classifyVar(name, value) === "secret") {
    return { ...base, kind: "unknown", confidence: "none" };
  }
  return { ...base, kind: "setting", confidence: "none" };
}

/** Detect a whole environment. Order: as given. */
export function detectAll(vars: { key: string; value: string | null }[]): Detection[] {
  return vars.map((v) => detect(v.key, v.value));
}
