import { createCipheriv, createHash, createSign, randomBytes } from "node:crypto";
import { http, bearer, requireField } from "../../http";
import { IntegrationError, type DestinationContext, type DestinationDefinition } from "../../types";
import { assertVarName, enc, selfHostedBase } from "./util";

// ── 1Password Connect ────────────────────────────────────────────────────────
type OpField = { id: string; label?: string; type?: string; purpose?: string };
export const onePassword: DestinationDefinition = {
  id: "1password",
  name: "1Password",
  color: "#0572EC",
  beta: true,
  description: "One API Credential item per variable in a vault, via your 1Password Connect server. Only the value field changes.",
  docsUrl: "https://developer.1password.com/docs/connect/api-reference/",
  connectFields: [
    { key: "baseUrl", label: "Connect server URL", type: "url", required: true, placeholder: "https://op-connect.example.com" },
    { key: "token", label: "Connect access token", type: "password", secret: true, required: true },
  ],
  targetFields: [
    { key: "vaultId", label: "Vault ID", required: true },
    { key: "fieldLabel", label: "Field label", default: "value", help: "The concealed field that holds the secret." },
  ],
  setup: [
    "Deploy a 1Password Connect server reachable over HTTPS from the internet.",
    "Create a Connect access token with read + write access to only the vault Keysquid should update.",
  ],
  async validate(c) {
    await http(`${selfHostedBase(c.config, "baseUrl", "Connect server URL")}/v1/vaults`, { headers: bearer(requireField(c.credential, "token")), untrustedHost: true });
    return {};
  },
  async discover(c) {
    const { data } = await http<{ id: string; name: string }[]>(`${selfHostedBase(c.config, "baseUrl", "Connect server URL")}/v1/vaults`, { headers: bearer(requireField(c.credential, "token")), untrustedHost: true });
    return data.map((v) => ({ label: v.name, target: { vaultId: v.id, fieldLabel: "value" } }));
  },
  async setVariables(c, target, vars) {
    const vault = `${selfHostedBase(c.config, "baseUrl", "Connect server URL")}/v1/vaults/${enc(requireField(target, "vaultId"))}`;
    const headers = bearer(requireField(c.credential, "token"));
    const label = target.fieldLabel?.trim() || "value";
    for (const [title, value] of Object.entries(vars)) {
      assertVarName(title);
      const { data: items } = await http<{ id: string; title: string }[]>(`${vault}/items?filter=${enc(`title eq "${title}"`)}`, { headers, untrustedHost: true });
      const matches = (items ?? []).filter((i) => i.title === title);
      if (matches.length > 1) throw new IntegrationError(`More than one item titled ${title} in this vault; Keysquid won't guess which to update.`);
      if (matches.length === 1) {
        const id = enc(matches[0]!.id);
        const { data: item } = await http<{ fields?: OpField[] }>(`${vault}/items/${id}`, { headers, untrustedHost: true, redact: [value] });
        const field = (item.fields ?? []).find((f) => f.label === label);
        const ops = field
          ? [{ op: "replace", path: `/fields/${field.id}/value`, value }]
          : [{ op: "add", path: "/fields", value: { label, type: "CONCEALED", value } }];
        await http(`${vault}/items/${id}`, { method: "PATCH", headers, json: ops, untrustedHost: true, redact: [value] });
      } else {
        await http(`${vault}/items`, {
          method: "POST",
          headers,
          json: { vault: { id: target.vaultId }, title, category: "API_CREDENTIAL", tags: ["keysquid"], fields: [{ label, type: "CONCEALED", value }] },
          untrustedHost: true,
          redact: [value],
        });
      }
    }
  },
};

// ── Keeper (Commander Service Mode REST API) ─────────────────────────────────
const KEEPER_UID = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$/;
async function keeper<T>(c: DestinationContext, command: string, secrets: string[] = []): Promise<T> {
  const base = selfHostedBase(c.config, "baseUrl", "Commander URL");
  const { data } = await http<{ status?: string; data?: T; error?: string; message?: string }>(`${base}/api/v1/executecommand`, {
    method: "POST",
    headers: { "api-key": requireField(c.credential, "apiKey", "API key") },
    json: { command },
    untrustedHost: true,
    timeoutMs: 30_000,
    retry: false,
    redact: secrets,
  });
  if (data?.status !== "success") throw new IntegrationError(`Keeper Commander rejected '${command.split(" ")[0]}': ${(data?.error || data?.message || "unknown error").slice(0, 200)}`);
  return data.data as T;
}
const shellQuote = (s: string) => `'${s.replace(/'/g, `'"'"'`)}'`;
export const keeperDest: DestinationDefinition = {
  id: "keeper",
  name: "Keeper",
  color: "#FFC700",
  beta: true,
  description: "Login records (password field) in a shared folder, via Keeper Commander Service Mode's REST API.",
  docsUrl: "https://docs.keeper.io/en/keeperpam/commander-cli/service-mode-rest-api",
  note: "Keeper has no public vault-write REST API; this needs Commander running in Service Mode.",
  connectFields: [
    { key: "baseUrl", label: "Commander Service Mode URL", type: "url", required: true, placeholder: "https://keeper-commander.example.com" },
    { key: "apiKey", label: "Service Mode API key", type: "password", secret: true, required: true },
  ],
  targetFields: [{ key: "folderUid", label: "Shared folder UID", required: true }],
  setup: [
    "Run Keeper Commander in Service Mode (service-create) behind HTTPS, logged in as a dedicated Keeper user that can edit only the target shared folder.",
    "Allow only these commands for the API key: sync-down, ls, get, record-add, record-update.",
  ],
  async validate(c) {
    await keeper(c, "whoami");
    return {};
  },
  async setVariables(c, target, vars) {
    const folder = requireField(target, "folderUid", "Shared folder UID");
    if (!KEEPER_UID.test(folder)) throw new IntegrationError("Invalid shared folder UID");
    await keeper(c, "sync-down");
    type Entry = { uid?: string; record_uid?: string; type?: string; title?: string; name?: string };
    const listing = await keeper<Entry[] | { records?: Entry[] }>(c, `ls --format=json ${folder}`);
    const entries = (Array.isArray(listing) ? listing.filter((e) => !e.type || e.type === "record") : (listing?.records ?? []))
      .map((e) => ({ uid: e.uid ?? e.record_uid, title: e.title ?? e.name }))
      .filter((e): e is { uid: string; title: string | undefined } => typeof e.uid === "string" && KEEPER_UID.test(e.uid));
    const byTitle = new Map<string, string[]>();
    for (const e of entries) {
      let title = e.title;
      if (!title) title = (await keeper<{ title?: string }>(c, `get --format=json ${e.uid}`))?.title;
      if (title) byTitle.set(title, [...(byTitle.get(title) ?? []), e.uid]);
    }
    for (const [name, value] of Object.entries(vars)) {
      assertVarName(name);
      const b64 = Buffer.from(value, "utf8").toString("base64");
      const field = shellQuote(`password=$BASE64:${b64}`);
      const uids = byTitle.get(name) ?? [];
      if (uids.length > 1) throw new IntegrationError(`More than one record titled ${name} in this folder; Keysquid won't guess which to update.`);
      if (uids.length === 1) await keeper(c, `record-update -f --record=${uids[0]} ${field}`, [value, b64]);
      else await keeper(c, `record-add -f --folder=${folder} --record-type=login --title=${shellQuote(name)} ${field}`, [value, b64]);
    }
  },
};

// ── Chef Infra Server data bags ──────────────────────────────────────────────
/** Chef signed-header auth, protocol version 1.3 (RSA-SHA256). */
export function chefHeaders(opts: { method: string; path: string; body: string; userId: string; privateKey: string; now?: Date }): Record<string, string> {
  const ts = (opts.now ?? new Date()).toISOString().replace(/\.\d{3}Z$/, "Z");
  const hash = createHash("sha256").update(opts.body, "utf8").digest("base64");
  const canonical = [`Method:${opts.method}`, `Path:${opts.path}`, `X-Ops-Content-Hash:${hash}`, "X-Ops-Sign:version=1.3", `X-Ops-Timestamp:${ts}`, `X-Ops-UserId:${opts.userId}`, "X-Ops-Server-API-Version:1"].join("\n");
  let sig: string;
  try {
    sig = createSign("RSA-SHA256").update(canonical).sign(opts.privateKey).toString("base64");
  } catch {
    throw new IntegrationError("The Chef client key isn't a valid PEM private key.");
  }
  const out: Record<string, string> = {
    "x-ops-sign": "version=1.3",
    "x-ops-userid": opts.userId,
    "x-ops-timestamp": ts,
    "x-ops-content-hash": hash,
    "x-ops-server-api-version": "1",
    "x-chef-version": "18.0.0",
  };
  sig.match(/.{1,60}/g)!.forEach((chunk, i) => (out[`x-ops-authorization-${i + 1}`] = chunk));
  return out;
}
/** Encrypted data bag item format version 3 (AES-256-GCM), readable by Chef::EncryptedDataBagItem. */
export function chefEncrypt(value: string, secret: string) {
  const key = createHash("sha256").update(secret, "utf8").digest();
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify({ json_wrapper: value }), "utf8"), cipher.final()]);
  return { encrypted_data: data.toString("base64"), iv: iv.toString("base64"), auth_tag: cipher.getAuthTag().toString("base64"), version: 3, cipher: "aes-256-gcm" };
}
async function chef<T>(c: DestinationContext, method: "GET" | "POST" | "PUT", sub: string, json?: unknown, opts: { okStatuses?: number[]; secrets?: string[] } = {}) {
  const base = selfHostedBase(c.config, "serverUrl", "Chef server URL");
  const org = requireField(c.config, "organization", "Organization");
  if (!/^[a-z0-9_-]+$/.test(org)) throw new IntegrationError("Organization must be the short org name");
  const url = new URL(`${base}/organizations/${org}${sub}`);
  const body = json === undefined ? "" : JSON.stringify(json);
  const key = requireField(c.credential, "privateKey", "Client key");
  const headers = chefHeaders({ method, path: url.pathname, body, userId: requireField(c.config, "userId", "Client/user name"), privateKey: key });
  return http<T>(url.toString(), { method, headers: { ...headers, ...(json !== undefined ? { "content-type": "application/json" } : {}) }, body: json === undefined ? undefined : body, untrustedHost: true, okStatuses: opts.okStatuses, redact: opts.secrets, retry: method === "GET" });
}
export const chefDataBags: DestinationDefinition = {
  id: "chef",
  name: "Chef Infra",
  color: "#F09820",
  beta: true,
  description: "Merges variables into one data bag item (encrypted with your data bag secret if you give one). Other keys in the item are kept.",
  docsUrl: "https://docs.chef.io/server/api_chef_server/#data",
  connectFields: [
    { key: "serverUrl", label: "Chef Infra Server URL", type: "url", required: true, placeholder: "https://chef.example.com" },
    { key: "organization", label: "Organization", required: true },
    { key: "userId", label: "Client or user name", required: true },
    { key: "privateKey", label: "Client key (PEM)", type: "textarea", secret: true, required: true },
    { key: "dataBagSecret", label: "Encrypted data bag secret", type: "password", secret: true, help: "Strongly recommended. Without it values are stored in plain text on the Chef server." },
  ],
  targetFields: [
    { key: "dataBag", label: "Data bag", required: true },
    { key: "item", label: "Item ID", required: true },
  ],
  setup: [
    "Create a dedicated Chef client (knife client create keysquid) and keep its key.",
    "Grant it read + update on only the target data bag (knife acl add client keysquid data <bag> read,update), plus create if the item doesn't exist yet.",
  ],
  async validate(c) {
    await chef(c, "GET", "/data");
    return {};
  },
  async setVariables(c, target, vars) {
    const bag = requireField(target, "dataBag");
    const item = requireField(target, "item", "Item ID");
    if (!/^[A-Za-z0-9_.:-]+$/.test(bag) || !/^[A-Za-z0-9_.:-]+$/.test(item)) throw new IntegrationError("Data bag and item IDs may only contain letters, digits, _ . : -");
    for (const k of Object.keys(vars)) if (k === "id") throw new IntegrationError('"id" is reserved in data bag items.');
    const secret = c.credential.dataBagSecret?.trim();
    const values = Object.fromEntries(Object.entries(vars).map(([k, v]) => [k, secret ? chefEncrypt(v, secret) : v]));
    const secrets = Object.values(vars);
    const cur = await chef<Record<string, unknown>>(c, "GET", `/data/${enc(bag)}/${enc(item)}`, undefined, { okStatuses: [404] });
    if (cur.status === 404) {
      await chef(c, "POST", `/data/${enc(bag)}`, { id: item, ...values }, { secrets });
      return;
    }
    await chef(c, "PUT", `/data/${enc(bag)}/${enc(item)}`, { ...cur.data, ...values, id: item }, { secrets });
  },
};
