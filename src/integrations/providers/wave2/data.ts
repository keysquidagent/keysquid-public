import { createHash, createPrivateKey, createPublicKey, createSign, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { http, bearer, requireField } from "../../http";
import { IntegrationError, type ProviderDefinition, type ProviderKey } from "../../types";
import { parseRedisTarget, withRedis, type RespValue } from "./resp";

// ── Snowflake user key pairs ─────────────────────────────────────────────────
// Snowflake users hold two public keys (RSA_PUBLIC_KEY and RSA_PUBLIC_KEY_2).
// Keysquid writes the new key into the free slot, the app switches, and revoking
// clears whichever slot still holds the old key's fingerprint.

const SF_ACCOUNT = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const UNQUOTED = /^[A-Za-z_][A-Za-z0-9_$]{0,254}$/;
const QUOTABLE = /^[A-Za-z0-9_$.@+-]{1,255}$/;

function sfAccount(config: Record<string, string>) {
  const a = (config.account ?? "").trim().replace(/\.snowflakecomputing\.com$/i, "");
  if (!SF_ACCOUNT.test(a)) throw new IntegrationError("Account identifier looks wrong, e.g. myorg-myaccount or xy12345.us-east-2.aws.");
  return a;
}
const sfHost = (config: Record<string, string>) => `https://${sfAccount(config).toLowerCase()}.snowflakecomputing.com`;

/** SQL identifier for a user name, never containing a quote. */
export function sfIdent(name: string | undefined): string {
  const n = (name ?? "").trim();
  if (UNQUOTED.test(n)) return n;
  if (QUOTABLE.test(n)) return `"${n}"`;
  throw new IntegrationError("User names may only contain letters, digits and _ $ . @ + -");
}

export function sfFingerprint(spkiDer: Buffer) {
  return `SHA256:${createHash("sha256").update(spkiDer).digest("base64")}`;
}

function sfJwt(config: Record<string, string>, user: string, privateKeyPem: string, passphrase?: string) {
  const key = createPrivateKey(passphrase ? { key: privateKeyPem, passphrase } : privateKeyPem);
  const der = createPublicKey(key).export({ type: "spki", format: "der" });
  const acct = sfAccount(config).split(".")[0]!.toUpperCase();
  const qualified = `${acct}.${user.toUpperCase()}`;
  const now = Math.floor(Date.now() / 1000);
  const enc = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
  const head = `${enc({ alg: "RS256", typ: "JWT" })}.${enc({ iss: `${qualified}.${sfFingerprint(der)}`, sub: qualified, iat: now, exp: now + 300 })}`;
  const s = createSign("RSA-SHA256");
  s.update(head);
  return `${head}.${s.sign(key).toString("base64url")}`;
}

function sfAuth(credential: Record<string, string>, config: Record<string, string>) {
  if (credential.adminToken) return { ...bearer(credential.adminToken), "x-snowflake-authorization-token-type": "PROGRAMMATIC_ACCESS_TOKEN" };
  const user = requireField(config, "adminUser", "Rotator user");
  return { ...bearer(sfJwt(config, user, requireField(credential, "adminPrivateKey", "Rotator private key"), credential.adminPassphrase || undefined)), "x-snowflake-authorization-token-type": "KEYPAIR_JWT" };
}

type SfResult = { data?: (string | null)[][]; statementHandle?: string; message?: string };

async function sfSql(credential: Record<string, string>, config: Record<string, string>, statement: string): Promise<(string | null)[][]> {
  const base = sfHost(config);
  const headers = sfAuth(credential, config);
  let { status, data } = await http<SfResult>(`${base}/api/v2/statements?requestId=${randomUUID()}`, {
    method: "POST",
    headers,
    json: { statement, timeout: 60, ...(config.role ? { role: config.role } : {}) },
    redact: [credential.adminToken ?? ""],
  });
  for (let i = 0; status === 202 && data.statementHandle && i < 20; i++) {
    await new Promise((r) => setTimeout(r, 1000));
    ({ status, data } = await http<SfResult>(`${base}/api/v2/statements/${encodeURIComponent(data.statementHandle)}`, { headers }));
  }
  if (status === 202) throw new IntegrationError("Snowflake is still running the statement; try again.", undefined, true);
  return data.data ?? [];
}

async function sfSlots(credential: Record<string, string>, config: Record<string, string>, user: string) {
  const rows = await sfSql(credential, config, `DESC USER ${user}`);
  const fp = (prop: string) => {
    const v = rows.find((r) => (r[0] ?? "").toUpperCase() === prop)?.[1];
    return v && v.startsWith("SHA256:") ? v : null;
  };
  return { 1: fp("RSA_PUBLIC_KEY_FP"), 2: fp("RSA_PUBLIC_KEY_2_FP") } as Record<1 | 2, string | null>;
}
const slotProp = (slot: 1 | 2) => (slot === 1 ? "RSA_PUBLIC_KEY" : "RSA_PUBLIC_KEY_2");

export const snowflakeKeyPair: ProviderDefinition = {
  id: "snowflake-user-key-pair",
  name: "Snowflake key pair",
  category: "database",
  color: "#29B5E8",
  description: "RSA key pairs for a Snowflake user, alternating between its two public-key slots so old and new overlap.",
  docsUrl: "https://docs.snowflake.com/en/user-guide/key-pair-auth#configuring-key-pair-rotation",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "account", label: "Account identifier", required: true, placeholder: "myorg-myaccount" },
    { key: "adminUser", label: "Rotator user", placeholder: "KEYSQUID_ROTATOR", help: "Needed for key-pair login. Leave empty if you paste a programmatic access token." },
    { key: "adminPrivateKey", label: "Rotator private key (PEM)", type: "textarea", secret: true, help: "PKCS#8 private key whose public key is set on the rotator user." },
    { key: "adminPassphrase", label: "Private key passphrase", type: "password", secret: true, help: "Only if the key is encrypted." },
    { key: "adminToken", label: "…or a programmatic access token", type: "password", secret: true, help: "Instead of a key pair. Snowflake requires a network policy on users with PATs." },
    { key: "role", label: "Role", placeholder: "KEYSQUID_ROTATOR", help: "Role Keysquid runs ALTER USER as. Defaults to the user's default role." },
  ],
  secretFields: [{ key: "user", label: "User to rotate", required: true, placeholder: "APP_SERVICE" }],
  outputs: [
    { key: "privateKey", label: "Private key (PEM)", defaultEnv: "SNOWFLAKE_PRIVATE_KEY" },
    { key: "user", label: "User", defaultEnv: "SNOWFLAKE_USER" },
    { key: "account", label: "Account", defaultEnv: "SNOWFLAKE_ACCOUNT" },
  ],
  setup: [
    "CREATE ROLE keysquid_rotator; CREATE USER keysquid_rotator TYPE = SERVICE DEFAULT_ROLE = keysquid_rotator; GRANT ROLE keysquid_rotator TO USER keysquid_rotator;",
    "For each user Keysquid rotates: GRANT MODIFY PROGRAMMATIC AUTHENTICATION METHODS ON USER app_service TO ROLE keysquid_rotator; (or transfer OWNERSHIP of the user to keysquid_rotator if your edition lacks that privilege).",
    "Generate a key pair for keysquid_rotator (openssl genrsa 2048 | openssl pkcs8 -topk8 -nocrypt), set its public key with ALTER USER keysquid_rotator SET RSA_PUBLIC_KEY = '…', and paste the private key here.",
    "The user being rotated should have at most one key set to begin with, so Keysquid has a free slot.",
  ],
  async validate({ credential, config }) {
    if (!credential.adminToken && !credential.adminPrivateKey) throw new IntegrationError("Paste the rotator's private key or a programmatic access token.");
    const rows = await sfSql(credential, config, "SELECT CURRENT_USER(), CURRENT_ROLE()");
    return { account: rows[0]?.[0] ?? undefined };
  },
  async create({ credential, config, secretConfig }) {
    const user = sfIdent(secretConfig.user);
    if (config.adminUser && sfIdent(config.adminUser).toUpperCase() === user.toUpperCase()) throw new IntegrationError("That's Keysquid's own user.");
    const slots = await sfSlots(credential, config, user);
    const slot: 1 | 2 | undefined = !slots[2] ? 2 : !slots[1] ? 1 : undefined;
    if (!slot) throw new IntegrationError("Both public-key slots on this user are in use. Retire the older key (or wait for Keysquid to retire it) and try again.");
    const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "der" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
    const pub = publicKey.toString("base64"); // [A-Za-z0-9+/=] only: safe in a SQL literal
    if (!/^[A-Za-z0-9+/=]+$/.test(pub)) throw new IntegrationError("Internal error encoding the public key");
    await sfSql(credential, config, `ALTER USER ${user} SET ${slotProp(slot)} = '${pub}'`);
    const fp = sfFingerprint(publicKey);
    return { values: { privateKey, user: secretConfig.user!.trim(), account: sfAccount(config) }, externalId: fp, meta: { slot: String(slot) } };
  },
  async revoke({ credential, config, secretConfig, log }, { externalId }) {
    const user = sfIdent(secretConfig.user);
    const slots = await sfSlots(credential, config, user);
    // Find the key by fingerprint, never by slot alone: the slot may hold a newer key by now.
    const slot = ([1, 2] as const).find((s) => slots[s] === externalId);
    if (!slot) {
      log("revoke", "That public key is no longer set on the user.");
      return;
    }
    await sfSql(credential, config, `ALTER USER ${user} UNSET ${slotProp(slot)}`);
  },
  adoptMeta: () => ({}),
  async listKeys({ credential, config, secretConfig }) {
    const user = sfIdent(secretConfig.user);
    const slots = await sfSlots(credential, config, user);
    return ([1, 2] as const)
      .filter((s) => slots[s])
      .map((s): ProviderKey => ({ externalId: slots[s]!, name: slotProp(s), hint: `${slots[s]!.slice(0, 14)}…`, status: "active", scope: secretConfig.user, meta: { slot: String(s) } }));
  },
};

// ── Redis ACL user passwords ─────────────────────────────────────────────────
// Redis ACL users can hold several passwords at once, so the new password is
// added next to the old one and the old one is removed later by its SHA-256
// hash — no second user needed and no plaintext kept for revocation.

const REDIS_USER = /^[A-Za-z0-9_.:@-]{1,128}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
function redisUser(v: string | undefined, label = "ACL user") {
  const u = (v ?? "").trim();
  if (!REDIS_USER.test(u)) throw new IntegrationError(`${label} may only contain letters, digits and _ . : @ -`);
  return u;
}
const pwHash = (pw: string) => createHash("sha256").update(pw).digest("hex");

/** ACL GETUSER (RESP2) → flat [k, v, k, v…]; pull out the password hashes. */
function passwordHashes(reply: RespValue): string[] {
  if (!Array.isArray(reply)) return [];
  for (let i = 0; i + 1 < reply.length; i += 2) {
    if (reply[i] === "passwords" && Array.isArray(reply[i + 1])) return (reply[i + 1] as RespValue[]).filter((h): h is string => typeof h === "string" && SHA256_HEX.test(h));
  }
  return [];
}

const redisAdmin = (credential: Record<string, string>) => ({ username: requireField(credential, "adminUser", "Admin user"), password: requireField(credential, "adminPassword", "Admin password") });

export const redisCredentials: ProviderDefinition = {
  id: "redis-credentials",
  name: "Redis ACL user",
  category: "database",
  color: "#DC382D",
  description: "Passwords for a Redis 6+ ACL user. The new password is added beside the old one, then the old one is removed.",
  docsUrl: "https://redis.io/docs/latest/commands/acl-setuser/",
  mode: "automatic",
  beta: true,
  connectFields: [
    { key: "host", label: "Host", required: true, placeholder: "redis.example.com" },
    { key: "port", label: "Port", type: "number", default: "6379" },
    { key: "tls", label: "TLS", type: "select", default: "on", options: [{ value: "on", label: "On (verified)" }, { value: "off", label: "Off: password crosses the network in clear" }] },
    { key: "caCert", label: "Server CA certificate (PEM)", type: "textarea", help: "Only if the server uses a private CA." },
    { key: "adminUser", label: "Admin ACL user", secret: true, required: true, placeholder: "keysquid" },
    { key: "adminPassword", label: "Admin password", type: "password", secret: true, required: true },
  ],
  secretFields: [{ key: "user", label: "ACL user to rotate", required: true, placeholder: "app" }],
  outputs: [
    { key: "url", label: "Connection URL", defaultEnv: "REDIS_URL" },
    { key: "username", label: "Username", defaultEnv: "REDIS_USERNAME" },
    { key: "password", label: "Password", defaultEnv: "REDIS_PASSWORD" },
  ],
  setup: [
    "Create an ACL user for Keysquid that can only manage ACL users: ACL SETUSER keysquid on >STRONG_PASSWORD +acl|setuser +acl|getuser +acl|whoami +acl|save (then ACL SAVE or CONFIG REWRITE).",
    "Note: a user that can run ACL SETUSER can grant itself more rights; keep its password in Keysquid only.",
    "Redis must be reachable from the internet. For replicas or a cluster, ACL changes aren't replicated — use a managed service's API instead, or point Keysquid at each node as its own connection.",
  ],
  caution: "Changes are made in memory; if your server loads ACLs from a file, Keysquid runs ACL SAVE so they survive restarts (CONFIG REWRITE for redis.conf users is up to you).",
  async validate({ credential, config }) {
    const who = await withRedis(parseRedisTarget(config), redisAdmin(credential), (cmd) => cmd("ACL", "WHOAMI"));
    return { account: typeof who === "string" ? who : undefined };
  },
  async create({ credential, config, secretConfig }) {
    const target = parseRedisTarget(config);
    const user = redisUser(secretConfig.user);
    if (user === credential.adminUser) throw new IntegrationError("That's Keysquid's own user.");
    const password = randomBytes(32).toString("base64url");
    await withRedis(target, redisAdmin(credential), async (cmd) => {
      const existing = await cmd("ACL", "GETUSER", user);
      if (existing === null) throw new IntegrationError(`ACL user ${user} doesn't exist. Create it with the permissions your app needs first.`);
      await cmd("ACL", "SETUSER", user, `>${password}`);
      await persistAcl(cmd);
    });
    const url = new URL(`${target.tls ? "rediss" : "redis"}://localhost`);
    url.hostname = target.host.includes(":") ? `[${target.host}]` : target.host;
    url.port = String(target.port);
    url.username = user;
    url.password = password;
    return { values: { url: url.toString(), username: user, password }, externalId: pwHash(password), meta: { user } };
  },
  async revoke({ credential, config, secretConfig }, { externalId, meta }) {
    if (!SHA256_HEX.test(externalId)) throw new IntegrationError("Expected the password's SHA-256 hash.");
    const user = redisUser(meta.user || secretConfig.user);
    await withRedis(parseRedisTarget(config), redisAdmin(credential), async (cmd) => {
      const reply = await cmd("ACL", "GETUSER", user);
      if (reply === null || !passwordHashes(reply).includes(externalId)) return; // already gone
      await cmd("ACL", "SETUSER", user, `!${externalId}`);
      await persistAcl(cmd);
    });
  },
  async verify({ config }, values) {
    await withRedis(parseRedisTarget(config), { username: values.username!, password: values.password! }, (cmd) => cmd("PING"));
  },
  async listKeys({ credential, config, secretConfig }) {
    const user = redisUser(secretConfig.user);
    const reply = await withRedis(parseRedisTarget(config), redisAdmin(credential), (cmd) => cmd("ACL", "GETUSER", user));
    return passwordHashes(reply).map((h): ProviderKey => ({ externalId: h, name: `${user} password`, hint: `sha256:${h.slice(0, 8)}…`, status: "active", scope: user, meta: { user } }));
  },
};

/** Persist ACL changes when the server uses an ACL file; harmless error otherwise. */
async function persistAcl(cmd: (...a: string[]) => Promise<RespValue>) {
  await cmd("ACL", "SAVE").catch(() => {
    /* No aclfile configured (or no permission): changes stay in memory. */
  });
}
