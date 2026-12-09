/**
 * Plain, non-secret settings (NODE_ENV, PORT, STORAGE_DIR, AI_MODEL,
 * STRIPE_PRICE_*, *_CLIENT_ID, feature flags…). They're stored like any other
 * variable, labelled "setting", and don't count towards the plan's secret
 * limit (see lib/quota.ts).
 *
 * Two ways to decide, because values are sealed in the browser (or in the
 * agent) and the server never sees them:
 * - by name alone (`isSettingName`): what the server falls back on;
 * - by name and value (`classifyVar`): run where the value is visible, before
 *   sealing, and only the resulting flag is sent (kv_secrets.is_setting).
 * Either way, a name that looks like a credential (KEY, SECRET, TOKEN,
 * PASSWORD, …) always counts as a secret: no free storage by flipping a flag.
 */
const EXACT = new Set([
  "NODE_ENV", "PORT", "HOST", "HOSTNAME", "TZ", "LANG", "LC_ALL", "DEBUG", "LOG_LEVEL", "LOGLEVEL", "LOG_FORMAT",
  "APP_ENV", "ENV", "ENVIRONMENT", "RAILS_ENV", "RACK_ENV", "FLASK_ENV", "DJANGO_SETTINGS_MODULE", "PYTHONUNBUFFERED", "PYTHONPATH",
  "NEXT_TELEMETRY_DISABLED", "NPM_CONFIG_PRODUCTION", "WEB_CONCURRENCY", "NODE_OPTIONS", "GENERATE_SOURCEMAP", "CI",
  "APP_NAME", "APP_URL", "BASE_URL", "SITE_URL", "PUBLIC_URL", "NEXTAUTH_URL", "VERCEL_URL", "CORS_ORIGIN", "ALLOWED_HOSTS",
  "REGION", "AWS_REGION", "AWS_DEFAULT_REGION", "TWILIO_ACCOUNT_SID", "MAILGUN_DOMAIN", "DD_SITE", "SENTRY_ENVIRONMENT",
  "PRELAUNCH", "MAINTENANCE", "MAINTENANCE_MODE",
]);
const PREFIXES = ["NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_", "NUXT_PUBLIC_", "GATSBY_", "STORYBOOK_"];
/** Feature flags: ENABLE_X, FEATURE_X, … */
const FLAG_PREFIXES = ["ENABLE_", "DISABLE_", "FEATURE_", "FF_", "FLAG_", "USE_", "ALLOW_", "SHOW_", "HIDE_"];
/**
 * Name endings that are configuration, not credentials: ids, prices, models,
 * folders, ports, regions, versions, addresses to send from or to, limits,
 * durations, flags. Kept free of JS-only regex syntax: the same source runs in
 * Postgres (see SETTING_NAME_SQL).
 */
const SUFFIX = "_(ID|IDS|SID|MODEL|MODELS|DIR|PATH|PORT|HOST|HOSTNAME|DOMAIN|REGION|ZONE|LOCATION|VERSION|EMAIL|EMAILS|FROM|TO|REPLY_TO|NAME|SLUG|TZ|LOCALE|LANGUAGE|MODE|LEVEL|ENV|STAGE|CAP|LIMIT|MAX|MIN|HOURS|DAYS|MINUTES|SECONDS|MS|TIMEOUT|TTL|SIZE|COUNT|TARGET|INTERVAL|RATE|USD|EUR|CURRENCY|BUCKET|QUEUE|TOPIC|CHANNEL|ENABLED|DISABLED|FLAG|FLAGS|LAUNCH)";
/** STRIPE_PRICE_STARTER, PRICE_ID_PRO, … */
const PRICE = "(^|_)PRICE(_|$)";

/**
 * Names that never count as settings, whatever their prefix or ending:
 * NEXT_PUBLIC_*, *_ID and friends with KEY/SECRET/TOKEN/… in them are secrets.
 */
const SECRETISH_SRC = "(KEY|SECRET|TOKEN|PASS|PWD|PRIVATE|CREDENTIAL|AUTH|DSN|SERVICE_ROLE|SALT|SIGNING|COOKIE|SESSION|WEBHOOK)";
const SECRETISH = new RegExp(SECRETISH_SRC);
/** Connection strings that normally carry a password (DATABASE_URL, REDIS_URL, MONGODB_URI…). */
const CREDENTIAL_URL = /^(DATABASE|DB|POSTGRES|POSTGRESQL|PG|MYSQL|MARIADB|MONGO|MONGODB|REDIS|KV|RABBITMQ|AMQP|KAFKA|ELASTIC|ELASTICSEARCH|CLICKHOUSE|TURSO|LIBSQL|DIRECT|SHADOW_DATABASE|CACHE|BROKER|CELERY_BROKER|QUEUE)(_[A-Z0-9]+)*_(URL|URI)$|_(DATABASE|DB|REDIS|MONGO|MONGODB|POSTGRES|PG|MYSQL)_(URL|URI)$/;

const SETTING_RE = new RegExp(`(${SUFFIX}$)|${PRICE}`);

/** Postgres regex equivalent of isSettingName (before the secret-name check), for quota counting in SQL. Keep in sync. */
export const SETTING_NAME_SQL = `^(${[...EXACT].join("|")}|(${PREFIXES.join("|")}).*|(${FLAG_PREFIXES.join("|")}).*|.*${SUFFIX}|(.*_)?PRICE(_.*)?)$`;
export const SECRETISH_SQL = SECRETISH_SRC;
export const CREDENTIAL_URL_SQL = CREDENTIAL_URL.source;

/** Credential-like name: always a secret. */
export function isSecretName(name: string): boolean {
  return SECRETISH.test(name) || CREDENTIAL_URL.test(name);
}

/** A plain setting by name alone (the server's rule, which never sees a value). */
export function isSettingName(name: string): boolean {
  if (isSecretName(name)) return false;
  return EXACT.has(name) || PREFIXES.some((p) => name.startsWith(p)) || FLAG_PREFIXES.some((p) => name.startsWith(p)) || SETTING_RE.test(name);
}

/** Does this variable count towards the plan's secret limit? `flag` is kv_secrets.is_setting (null: decide by name). */
export function countsAsSecret(name: string, flag: boolean | null | undefined): boolean {
  if (isSecretName(name)) return true;
  return !(flag ?? isSettingName(name));
}

/** The flag a client may store: a credential-like name can't be marked as a setting. */
export function allowedSettingFlag(name: string, flag: boolean | null | undefined): boolean | null {
  if (flag === undefined || flag === null) return null;
  return flag && isSecretName(name) ? false : flag;
}

/** A Railway reference variable (${{Postgres.DATABASE_URL}}): Railway fills it in, Keysquid leaves it alone. */
export const RAILWAY_REFERENCE = /^\s*\$\{\{\s*[^{}]+\s*\}\}\s*$/;
export const isReference = (value: string | null | undefined) => typeof value === "string" && value.includes("${{");

function entropy(s: string): number {
  const f = new Map<string, number>();
  for (const ch of s) f.set(ch, (f.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A URL with a user (and usually a password) before the host: postgres://u:p@host, redis://:p@host, https://token@host. */
const URL_WITH_USERINFO = /^[a-z][a-z0-9+.-]*:\/\/[^/@\s]+@/i;
const PEM = /-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE|OPENSSH)/;
const JWT = /^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+$/;
/** A URL that carries a credential in its query string (?api_key=…, &token=…). */
const URL_WITH_SECRET_PARAM = /^[a-z][a-z0-9+.-]*:\/\/\S*[?&](?:api[_-]?key|key|token|access[_-]?token|secret|sig|signature|password|pass|auth)=/i;
/** Values that are plainly configuration: numbers, booleans, plain URLs, email lists, paths, short words. */
const PLAIN = /^(?:-?\d+(?:\.\d+)?|true|false|yes|no|on|off|[a-z][a-z0-9+.-]*:\/\/[^@\s]*|[^\s@,]+@[^\s@,]+(?:\s*,\s*[^\s@,]+@[^\s@,]+)*|\/[\w./-]*|[\w.:/ -]{0,40})$/i;

/** A list of plain URLs or words (JSON array or comma/space separated), e.g. SAME_AS=["https://x.com/acme",…]. */
function isPlainList(v: string): boolean {
  let items: unknown[] | null = null;
  if (v.startsWith("[")) {
    try {
      const j = JSON.parse(v);
      if (Array.isArray(j)) items = j;
    } catch {
      /* not JSON */
    }
  } else if (/[,\s]/.test(v)) items = v.split(/[\s,]+/).filter(Boolean);
  if (!items || items.length < 2) return false;
  return items.every((x) => typeof x === "string" && x.length <= 300 && !URL_WITH_USERINFO.test(x) && !URL_WITH_SECRET_PARAM.test(x) && (/^[a-z][a-z0-9+.-]*:\/\/[^@\s]*$/i.test(x) || /^[\w.@:/ -]{0,60}$/.test(x)) && !(x.length >= 20 && !/^[a-z][a-z0-9+.-]*:\/\//i.test(x) && entropy(x) >= 3.5));
}

/** The value is shaped like a credential (whatever the name). */
export function looksLikeCredential(value: string): boolean {
  const v = value.trim();
  if (!v) return false;
  if (URL_WITH_USERINFO.test(v) || URL_WITH_SECRET_PARAM.test(v) || PEM.test(v) || JWT.test(v)) return true;
  if (/\s/.test(v)) return false;
  // Long and random: a key, whatever it's called.
  return v.length >= 20 && entropy(v) >= 3.5 && !/^[a-z][a-z0-9+.-]*:\/\/[^@\s]*$/i.test(v) && !/^[\w.+-]+@[\w-]+(\.[\w-]+)+$/.test(v);
}

/**
 * Secret or setting, from the name and (where it's visible) the value. Runs
 * in the browser before sealing and in the agent while importing; only the
 * answer leaves. `known` is true when a detection rule already recognised the
 * value as a provider key (those are always secrets).
 */
export function classifyVar(name: string, value: string | null, known = false): "secret" | "setting" {
  if (known || isSecretName(name)) return "secret";
  if (value === null) return isSettingName(name) ? "setting" : "secret";
  if (isReference(value)) return "setting";
  const v = value.trim();
  // Big blobs (JSON service accounts, bundles): count them, and don't run the shape checks on them.
  if (v.length > 4096) return "secret";
  if (URL_WITH_USERINFO.test(v) || URL_WITH_SECRET_PARAM.test(v) || PEM.test(v) || JWT.test(v)) return "secret";
  if (isSettingName(name)) return "setting";
  if (isPlainList(v)) return "setting";
  if (PLAIN.test(v) && !looksLikeCredential(v)) return "setting";
  return looksLikeCredential(v) ? "secret" : "setting";
}
