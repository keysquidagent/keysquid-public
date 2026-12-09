import { Secret, TOTP, URI } from "otpauth";
import { dynamicDeps, driverError, type LdapAttrs, type LdapChange, type LdapConn, type TlsMode } from "../deps";
import { basicAuth, checkUrl, request, signJwtRs256, type HostPolicy } from "../net";
import type { DynamicEngine, DynamicField, Lease, LeaseCtx } from "../types";
import {
  DynamicError,
  VAR_RULES,
  addSeconds,
  assertGenerated,
  assertTtl,
  field,
  generatePassword,
  generateUsername,
  intIn,
  isoUtc,
  list,
  log,
  openForRevoke,
  parseJson,
  renderTemplate,
  req,
  sealForRevoke,
  shortLeaseId,
} from "../util";

type Ctx = Pick<LeaseCtx, "config" | "credential">;
const minDate = (a: Date, b: Date) => (a.getTime() <= b.getTime() ? a : b);

/** Revoke a credential whose only revocation path needs the credential itself (sealed in meta). */
function unsealOrExpired(ctx: Omit<LeaseCtx, "ttlSeconds">, key: string, meta: Record<string, string>, what: string): string | null {
  const exp = meta.providerExpiresAt ? new Date(meta.providerExpiresAt) : null;
  if (exp && exp.getTime() <= ctx.now.getTime()) {
    log(ctx, `${what} already expired at ${meta.providerExpiresAt}.`);
    return null;
  }
  const token = meta.sealedToken ? openForRevoke(key, ctx.leaseId, meta.sealedToken) : null;
  if (!token) throw new DynamicError(`Can't revoke this ${what}: the admin credential changed since it was issued. It expires on its own at ${meta.providerExpiresAt ?? "its expiry"}.`);
  return token;
}

// ── GCP IAM (impersonated short-lived access tokens) ─────────────────────

const gcpFields: DynamicField[] = [
  { key: "serviceAccountJson", label: "Keysquid service account key (JSON)", type: "textarea", secret: true, required: true },
  { key: "targetServiceAccount", label: "Service account to impersonate", required: true, placeholder: "app-reader@my-project.iam.gserviceaccount.com" },
  { key: "scopes", label: "OAuth scopes", default: "https://www.googleapis.com/auth/cloud-platform", help: "Comma separated." },
  { key: "delegates", label: "Delegation chain", help: "Optional, comma-separated service accounts between Keysquid and the target." },
  { key: "maxLifetime", label: "Maximum token lifetime (seconds)", type: "number", default: "3600", help: "Up to 43200 if the org policy constraints/iam.allowServiceAccountCredentialLifetimeExtension allows it." },
];
const SA_EMAIL = /^[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.(gserviceaccount\.com|googleusercontent\.com)$/;

async function googleAdminToken(ctx: Ctx & { now: Date }): Promise<{ token: string; key: string }> {
  let sa: { client_email?: string; private_key?: string };
  sa = parseJson(req(ctx.credential, "serviceAccountJson", "Service account key"), "Service account key");
  if (!sa.client_email || !sa.private_key) throw new DynamicError("The service account JSON is missing client_email or private_key.");
  const iat = Math.floor(ctx.now.getTime() / 1000);
  const assertion = signJwtRs256({ iss: sa.client_email, scope: "https://www.googleapis.com/auth/cloud-platform", aud: "https://oauth2.googleapis.com/token", iat, exp: iat + 600 }, sa.private_key);
  const r = await request<{ access_token: string }>("https://oauth2.googleapis.com/token", { method: "POST", form: { grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer", assertion }, redact: [assertion] });
  return { token: r.data.access_token, key: sa.private_key };
}

export const gcpIamDynamic: DynamicEngine = {
  id: "gcp-iam",
  name: "GCP IAM",
  category: "cloud",
  description: "Short-lived OAuth access tokens for a Google Cloud service account, minted by impersonation (IAM Credentials API).",
  docsUrl: "https://cloud.google.com/iam/docs/reference/credentials/rest/v1/projects.serviceAccounts/generateAccessToken",
  color: "#4285F4",
  configFields: gcpFields,
  outputs: [
    { key: "accessToken", label: "Access token" },
    { key: "serviceAccount", label: "Service account" },
  ],
  setup: [
    "Enable the IAM Service Account Credentials API (iamcredentials.googleapis.com) in the project.",
    "Create a service account for Keysquid with no project roles, and download a JSON key.",
    "On the target service account only, grant Keysquid's account roles/iam.serviceAccountTokenCreator.",
    "Tokens can't be revoked early; keep lease TTLs short (≤ 1 h by default).",
  ],
  async validate(ctx) {
    const target = req(ctx.config, "targetServiceAccount", "Service account");
    if (!SA_EMAIL.test(target)) throw new DynamicError("Target must be a service account email.");
    const { token } = await googleAdminToken(ctx);
    await request(`https://iam.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(target)}`, { headers: { authorization: `Bearer ${token}` }, okStatuses: [403] });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const target = req(ctx.config, "targetServiceAccount", "Service account");
    if (!SA_EMAIL.test(target)) throw new DynamicError("Target must be a service account email.");
    const max = intIn(ctx.config.maxLifetime, 3600, 1, 43200, "Maximum token lifetime");
    const lifetime = Math.min(ttl, max);
    if (lifetime < ttl) log(ctx, `Token lifetime capped at ${lifetime}s.`);
    const { token } = await googleAdminToken(ctx);
    const delegates = list(ctx.config.delegates).map((d) => `projects/-/serviceAccounts/${d}`);
    const r = await request<{ accessToken: string; expireTime: string }>(`https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/${encodeURIComponent(target)}:generateAccessToken`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      json: { scope: list(field(gcpFields, ctx.config, "scopes")), lifetime: `${lifetime}s`, ...(delegates.length ? { delegates } : {}) },
    });
    const expiresAt = r.data.expireTime ? new Date(r.data.expireTime) : addSeconds(ctx.now, lifetime);
    return { values: { accessToken: r.data.accessToken, serviceAccount: target }, externalId: `${target}#${shortLeaseId(ctx.leaseId)}`, meta: { serviceAccount: target, providerExpiresAt: isoUtc(expiresAt) }, expiresAt };
  },
  async revoke(ctx) {
    // Impersonated access tokens can't be revoked; they expire at expireTime (≤ the lease TTL).
    log(ctx, "Google short-lived access tokens can't be revoked early; it expires on its own.");
  },
};

// ── Azure Entra ID (application client secrets via Microsoft Graph) ───────

const azFields: DynamicField[] = [
  { key: "tenantId", label: "Tenant ID", required: true },
  { key: "clientId", label: "Keysquid app (client) ID", required: true },
  { key: "clientSecret", label: "Keysquid app client secret", type: "password", secret: true, required: true },
  { key: "targetAppId", label: "Application (client) ID to issue secrets for", required: true },
];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const GRAPH = "https://graph.microsoft.com/v1.0";

async function graphToken(ctx: Ctx): Promise<string> {
  const tenant = req(ctx.config, "tenantId", "Tenant ID");
  if (!GUID.test(tenant) && !/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(tenant)) throw new DynamicError("Tenant ID must be a GUID or a verified domain.");
  const secret = req(ctx.credential, "clientSecret", "Client secret");
  const r = await request<{ access_token: string }>(`https://login.microsoftonline.com/${encodeURIComponent(tenant)}/oauth2/v2.0/token`, {
    method: "POST",
    form: { grant_type: "client_credentials", client_id: req(ctx.config, "clientId", "Client ID"), client_secret: secret, scope: "https://graph.microsoft.com/.default" },
    redact: [secret],
  });
  return r.data.access_token;
}

async function targetApp(ctx: Ctx, token: string): Promise<{ id: string; appId: string }> {
  const appId = req(ctx.config, "targetAppId", "Target application ID");
  if (!GUID.test(appId)) throw new DynamicError("Target application ID must be a GUID.");
  const r = await request<{ id: string; appId: string }>(`${GRAPH}/applications(appId='${appId}')?$select=id,appId`, { headers: { authorization: `Bearer ${token}` } });
  return r.data;
}

export const azureEntraIdDynamic: DynamicEngine = {
  id: "azure-entra-id",
  name: "Azure Entra ID",
  category: "identity",
  description: "Temporary client secrets on an Entra ID app registration (addPassword with an end date), removed when the lease ends.",
  docsUrl: "https://learn.microsoft.com/graph/api/application-addpassword",
  color: "#0078D4",
  configFields: azFields,
  outputs: [
    { key: "tenantId", label: "Tenant ID" },
    { key: "clientId", label: "Client ID" },
    { key: "clientSecret", label: "Client secret" },
  ],
  setup: [
    "Register an app for Keysquid and grant it the Microsoft Graph application permission Application.ReadWrite.OwnedBy (admin consent required).",
    "Make Keysquid's service principal an owner of the target app registration (Entra ID → App registrations → target → Owners). OwnedBy limits Keysquid to apps it owns.",
    "New secrets can take a few seconds to replicate across Entra ID.",
  ],
  async validate(ctx) {
    await targetApp(ctx, await graphToken(ctx));
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const expiresAt = addSeconds(ctx.now, ttl);
    const token = await graphToken(ctx);
    const app = await targetApp(ctx, token);
    const r = await request<{ keyId: string; secretText: string; endDateTime?: string }>(`${GRAPH}/applications/${encodeURIComponent(app.id)}/addPassword`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}` },
      json: { passwordCredential: { displayName: `keysquid-lease-${shortLeaseId(ctx.leaseId)}`, endDateTime: isoUtc(expiresAt) } },
    });
    if (!r.data.keyId || !r.data.secretText) throw new DynamicError("Graph addPassword returned no secret.");
    return {
      values: { tenantId: req(ctx.config, "tenantId"), clientId: app.appId, clientSecret: r.data.secretText },
      externalId: r.data.keyId,
      meta: { applicationObjectId: app.id },
      expiresAt,
    };
  },
  async revoke(ctx, lease) {
    if (!GUID.test(lease.externalId)) throw new DynamicError("Lease key id isn't a GUID.");
    const token = await graphToken(ctx);
    const objectId = lease.meta.applicationObjectId || (await targetApp(ctx, token)).id;
    const headers = { authorization: `Bearer ${token}` };
    const r = await request(`${GRAPH}/applications/${encodeURIComponent(objectId)}/removePassword`, { method: "POST", headers, json: { keyId: lease.externalId }, okStatuses: [400, 404] });
    if (r.status === 404) return log(ctx, "The application no longer exists.");
    if (r.status === 400) {
      // Already removed? Confirm before treating it as success.
      const app = await request<{ passwordCredentials?: { keyId: string }[] }>(`${GRAPH}/applications/${encodeURIComponent(objectId)}?$select=passwordCredentials`, { headers });
      if ((app.data.passwordCredentials ?? []).some((p) => p.keyId === lease.externalId)) throw new DynamicError(`Graph refused to remove secret ${lease.externalId}: ${r.text.slice(0, 200)}`, 400);
      log(ctx, "Secret was already removed.");
    }
  },
};

// ── Kubernetes (TokenRequest; optional temporary ServiceAccount + binding) ─

const k8sFields: DynamicField[] = [
  { key: "apiUrl", label: "API server URL", required: true, placeholder: "https://k8s.example.com:6443" },
  { key: "ca", label: "Cluster CA certificate (PEM)", type: "textarea", help: "certificate-authority-data from your kubeconfig, base64-decoded." },
  { key: "token", label: "Keysquid service account token", type: "password", secret: true, required: true },
  { key: "namespace", label: "Namespace", required: true, default: "default" },
  {
    key: "mode",
    label: "Mode",
    type: "select",
    default: "temporary",
    options: [
      { value: "temporary", label: "Create a temporary ServiceAccount + binding per lease (revocable)" },
      { value: "existing", label: "Token for an existing ServiceAccount (expires on its own, min 10 min)" },
    ],
  },
  { key: "serviceAccountName", label: "Existing ServiceAccount", help: "Existing mode." },
  { key: "roleKind", label: "Role kind", type: "select", default: "ClusterRole", options: [{ value: "ClusterRole", label: "ClusterRole" }, { value: "Role", label: "Role" }], help: "Temporary mode." },
  { key: "roleName", label: "Role name", default: "view", help: "Temporary mode: bound to the ServiceAccount in the namespace." },
  { key: "bindingScope", label: "Binding scope", type: "select", default: "namespace", options: [{ value: "namespace", label: "RoleBinding (this namespace)" }, { value: "cluster", label: "ClusterRoleBinding (all namespaces)" }] },
  { key: "audiences", label: "Token audiences", help: "Optional, comma separated. Defaults to the API server." },
];
const DNS_LABEL = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const DNS_SUB = /^[a-z0-9]([-a-z0-9.:]{0,251}[a-z0-9])?$/;

function k8s(ctx: Ctx) {
  const base = checkUrl(req(ctx.config, "apiUrl", "API server URL"), "selfhosted", "API server URL");
  const ns = field(k8sFields, ctx.config, "namespace");
  if (!DNS_LABEL.test(ns)) throw new DynamicError("Namespace isn't a valid name.");
  const token = req(ctx.credential, "token", "Service account token");
  const call = <T>(path: string, o: { method?: "GET" | "POST" | "DELETE"; json?: unknown; okStatuses?: number[] } = {}) =>
    request<T>(`${base}${path}`, { ...o, policy: "selfhosted" as HostPolicy, ca: ctx.config.ca?.trim() || undefined, headers: { authorization: `Bearer ${token}` } });
  return { ns, call };
}

type TokenRequest = { status: { token: string; expirationTimestamp: string } };

export const kubernetesDynamic: DynamicEngine = {
  id: "kubernetes",
  name: "Kubernetes",
  category: "cloud",
  description: "Short-lived ServiceAccount tokens (TokenRequest API). In temporary mode each lease gets its own ServiceAccount and binding, deleted at expiry.",
  docsUrl: "https://kubernetes.io/docs/reference/kubernetes-api/authentication-resources/token-request-v1/",
  color: "#326CE5",
  configFields: k8sFields,
  outputs: [
    { key: "token", label: "Token" },
    { key: "serviceAccount", label: "ServiceAccount" },
    { key: "namespace", label: "Namespace" },
  ],
  setup: [
    "Create a ServiceAccount for Keysquid and a long-lived token for it (a Secret of type kubernetes.io/service-account-token).",
    "Existing mode: grant it create on serviceaccounts/token for the target ServiceAccount only (resourceNames).",
    "Temporary mode: grant it create/delete on serviceaccounts, serviceaccounts/token and rolebindings in the namespace, plus bind on the role you hand out (verb bind, resourceNames: [<role>]) — RBAC then can't escalate beyond it.",
    "API servers inside your network need a Keysquid agent; paste the cluster CA so TLS is verified.",
  ],
  async validate(ctx) {
    const { ns, call } = k8s(ctx);
    if (field(k8sFields, ctx.config, "mode") === "existing") {
      const sa = req(ctx.config, "serviceAccountName", "Existing ServiceAccount");
      if (!DNS_SUB.test(sa)) throw new DynamicError("ServiceAccount name isn't valid.");
      await call(`/api/v1/namespaces/${ns}/serviceaccounts/${sa}`);
    } else {
      await call(`/api/v1/namespaces/${ns}/serviceaccounts?limit=1`);
    }
  },
  async create(ctx): Promise<Lease> {
    const ttl = assertTtl(ctx.ttlSeconds);
    const { ns, call } = k8s(ctx);
    const mode = field(k8sFields, ctx.config, "mode");
    const audiences = list(ctx.config.audiences);
    // The API server rejects expirationSeconds < 600 and may shorten long requests.
    const tokenBody = (secs: number) => ({ apiVersion: "authentication.k8s.io/v1", kind: "TokenRequest", spec: { expirationSeconds: Math.max(600, secs), ...(audiences.length ? { audiences } : {}) } });

    if (mode === "existing") {
      const sa = req(ctx.config, "serviceAccountName", "Existing ServiceAccount");
      if (!DNS_SUB.test(sa)) throw new DynamicError("ServiceAccount name isn't valid.");
      const r = await call<TokenRequest>(`/api/v1/namespaces/${ns}/serviceaccounts/${sa}/token`, { method: "POST", json: tokenBody(ttl) });
      const expiresAt = new Date(r.data.status.expirationTimestamp);
      if (Math.abs(expiresAt.getTime() - addSeconds(ctx.now, ttl).getTime()) > 60_000) log(ctx, `The API server issued the token until ${isoUtc(expiresAt)}.`);
      return { values: { token: r.data.status.token, serviceAccount: sa, namespace: ns }, externalId: `${ns}/${sa}#${shortLeaseId(ctx.leaseId)}`, meta: { mode, namespace: ns }, expiresAt };
    }

    const name = generateUsername(ctx.leaseId, { sep: "-" });
    const roleKind = field(k8sFields, ctx.config, "roleKind");
    const roleName = field(k8sFields, ctx.config, "roleName");
    const cluster = field(k8sFields, ctx.config, "bindingScope") === "cluster";
    if (!["Role", "ClusterRole"].includes(roleKind) || !DNS_SUB.test(roleName)) throw new DynamicError("Role kind/name aren't valid.");
    if (cluster && roleKind !== "ClusterRole") throw new DynamicError("A ClusterRoleBinding must reference a ClusterRole.");
    const expiresAt = addSeconds(ctx.now, ttl);
    const metadata = { name, labels: { "app.kubernetes.io/managed-by": "keysquid" }, annotations: { "keysquid.com/lease-id": ctx.leaseId, "keysquid.com/expires-at": isoUtc(expiresAt) } };
    await call(`/api/v1/namespaces/${ns}/serviceaccounts`, { method: "POST", json: { apiVersion: "v1", kind: "ServiceAccount", metadata } });
    try {
      await call(cluster ? `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings` : `/apis/rbac.authorization.k8s.io/v1/namespaces/${ns}/rolebindings`, {
        method: "POST",
        json: {
          apiVersion: "rbac.authorization.k8s.io/v1",
          kind: cluster ? "ClusterRoleBinding" : "RoleBinding",
          metadata,
          roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: roleKind, name: roleName },
          subjects: [{ kind: "ServiceAccount", name, namespace: ns }],
        },
      });
      const r = await call<TokenRequest>(`/api/v1/namespaces/${ns}/serviceaccounts/${name}/token`, { method: "POST", json: tokenBody(ttl) });
      return { values: { token: r.data.status.token, serviceAccount: name, namespace: ns }, externalId: name, meta: { mode, namespace: ns, binding: cluster ? "cluster" : "namespace" }, expiresAt };
    } catch (e) {
      await kubernetesDynamic.revoke(ctx, { externalId: name, meta: { mode, namespace: ns, binding: cluster ? "cluster" : "namespace" } }).catch(() => {});
      throw e;
    }
  },
  async revoke(ctx, lease) {
    if (lease.meta.mode === "existing") return log(ctx, "Tokens for an existing ServiceAccount can't be revoked individually; it expires on its own.");
    const name = assertGenerated(lease.externalId);
    const { call } = k8s(ctx);
    const ns = lease.meta.namespace || field(k8sFields, ctx.config, "namespace");
    if (!DNS_LABEL.test(ns)) throw new DynamicError("Namespace isn't valid.");
    const binding = lease.meta.binding === "cluster" ? `/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/${name}` : `/apis/rbac.authorization.k8s.io/v1/namespaces/${ns}/rolebindings/${name}`;
    await call(binding, { method: "DELETE", okStatuses: [404] });
    // Deleting the ServiceAccount invalidates every token bound to it immediately.
    const r = await call(`/api/v1/namespaces/${ns}/serviceaccounts/${name}`, { method: "DELETE", okStatuses: [404] });
    if (r.status === 404) log(ctx, `${name} is already gone.`);
  },
};

// ── LDAP (temporary entries from LDIF templates) ───────────────────────────

export type LdifRecord = { dn: string; changetype: "add" | "delete" | "modify"; attrs: LdapAttrs; changes: LdapChange[] };

/** Minimal LDIF (RFC 2849) parser: add/delete/modify records, folded lines, comments, `::` base64 values. */
export function parseLdif(text: string): LdifRecord[] {
  const unfolded = text.replace(/\r\n/g, "\n").replace(/\n /g, "");
  const records: LdifRecord[] = [];
  for (const block of unfolded.split(/\n\s*\n/)) {
    const lines = block.split("\n").filter((l) => l.trim() && !l.startsWith("#"));
    if (!lines.length) continue;
    const kv = lines.map((l) => {
      const m = /^([A-Za-z0-9;.-]+)(::?)\s*(.*)$/.exec(l);
      if (!m) {
        if (l.trim() === "-") return { k: "-", v: "" as string | Buffer };
        throw new DynamicError(`Invalid LDIF line: ${l.slice(0, 60)}`);
      }
      return { k: m[1]!, v: m[2] === "::" ? Buffer.from(m[3]!, "base64") : m[3]! };
    });
    if (kv[0]!.k.toLowerCase() !== "dn") throw new DynamicError("Each LDIF record must start with dn:");
    const dn = String(kv[0]!.v);
    let i = 1;
    let changetype: LdifRecord["changetype"] = "add";
    if (kv[1]?.k.toLowerCase() === "changetype") {
      const ct = String(kv[1].v).toLowerCase();
      if (ct !== "add" && ct !== "delete" && ct !== "modify") throw new DynamicError(`Unsupported LDIF changetype: ${ct}`);
      changetype = ct;
      i = 2;
    }
    const rec: LdifRecord = { dn, changetype, attrs: {}, changes: [] };
    if (changetype === "add") {
      for (; i < kv.length; i++) (rec.attrs[kv[i]!.k] ??= []).push(kv[i]!.v);
    } else if (changetype === "modify") {
      while (i < kv.length) {
        const op = kv[i]!.k.toLowerCase();
        if (op !== "add" && op !== "delete" && op !== "replace") throw new DynamicError(`Expected add:/delete:/replace: in modify record, got ${op}`);
        const type = String(kv[i]!.v);
        const values: (string | Buffer)[] = [];
        for (i++; i < kv.length && kv[i]!.k !== "-"; i++) values.push(kv[i]!.v);
        i++; // skip "-"
        rec.changes.push({ operation: op, type, values });
      }
    }
    records.push(rec);
  }
  return records;
}

const ldapFields: DynamicField[] = [
  { key: "url", label: "LDAP URL", required: true, placeholder: "ldaps://ldap.example.com:636", help: "ldaps://, or ldap:// with StartTLS. Private hosts are fine via a Keysquid agent." },
  { key: "bindDn", label: "Bind DN", required: true, placeholder: "cn=keysquid,ou=service,dc=example,dc=com" },
  { key: "bindPassword", label: "Bind password", type: "password", secret: true, required: true },
  {
    key: "tls",
    label: "TLS",
    type: "select",
    default: "verify",
    options: [
      { value: "verify", label: "Verify the certificate" },
      { value: "require", label: "Don't verify the certificate" },
      { value: "disable", label: "No StartTLS on ldap:// (passwords sent in clear)" },
    ],
  },
  { key: "ca", label: "CA certificate (PEM)", type: "textarea" },
  { key: "usersDn", label: "Users DN", required: true, placeholder: "ou=users,dc=example,dc=com", help: "Available as {{users_dn}}." },
  {
    key: "creationLdif",
    label: "Creation LDIF",
    type: "textarea",
    default: "dn: cn={{username}},{{users_dn}}\nobjectClass: inetOrgPerson\ncn: {{username}}\nsn: {{username}}\nuid: {{username}}\nuserPassword: {{password}}",
    help: "Placeholders: {{username}}, {{password}}, {{password_ad}} (base64 unicodePwd for Active Directory: unicodePwd:: {{password_ad}}), {{users_dn}}, {{expiration}}.",
  },
  { key: "revocationLdif", label: "Revocation LDIF", type: "textarea", default: "dn: cn={{username}},{{users_dn}}\nchangetype: delete" },
];
const ldapRules = { username: VAR_RULES.username, password: VAR_RULES.password, password_ad: VAR_RULES.base64, users_dn: VAR_RULES.dn, expiration: VAR_RULES.expiration };
/** AD expects the password as a quoted UTF-16LE string. */
const adPassword = (p: string) => Buffer.from(`"${p}"`, "utf16le").toString("base64");

async function withLdap<T>(ctx: Ctx, fn: (c: LdapConn) => Promise<T>): Promise<T> {
  const url = req(ctx.config, "url", "LDAP URL");
  if (!/^ldaps?:\/\/[A-Za-z0-9.\-[\]:]+(:\d+)?\/?$/.test(url)) throw new DynamicError("LDAP URL must look like ldaps://host:636.");
  const pass = req(ctx.credential, "bindPassword", "Bind password");
  const tls = field(ldapFields, ctx.config, "tls") as TlsMode;
  let c: LdapConn;
  try {
    c = await dynamicDeps.ldap({ url, bindDn: req(ctx.config, "bindDn", "Bind DN"), bindPassword: pass, ca: ctx.config.ca?.trim() || undefined, tls, timeoutMs: 15_000 });
  } catch (e) {
    throw driverError(e, "Couldn't bind to LDAP", [pass]);
  }
  try {
    return await fn(c);
  } catch (e) {
    throw driverError(e, "LDAP operation failed", [pass]);
  } finally {
    await c.close().catch(() => {});
  }
}

async function applyLdif(c: LdapConn, recs: LdifRecord[], tolerateMissing: boolean) {
  for (const r of recs) {
    try {
      if (r.changetype === "add") await c.add(r.dn, r.attrs);
      else if (r.changetype === "modify") await c.modify(r.dn, r.changes);
      else if (!tolerateMissing || (await c.exists(r.dn))) await c.del(r.dn);
    } catch (e) {
      if (tolerateMissing && (e as { code?: number }).code === 32) continue; // noSuchObject
      throw e;
    }
  }
}

export const ldapDynamic: DynamicEngine = {
  id: "ldap",
  name: "LDAP",
  category: "identity",
  description: "Temporary directory users (OpenLDAP, Active Directory, …) created from an LDIF template and deleted when the lease ends.",
  docsUrl: "https://developer.hashicorp.com/vault/docs/secrets/ldap#dynamic-credentials",
  color: "#2F5D8A",
  beta: true,
  configFields: ldapFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
    { key: "dn", label: "DN" },
  ],
  setup: [
    "Create a bind account for Keysquid that can only create and delete entries under the users DN (OpenLDAP: an olcAccess rule granting write on the users OU; AD: delegate “Create, delete and manage user accounts” on the OU).",
    "Active Directory requires LDAPS to set passwords: use unicodePwd:: {{password_ad}} and enable the account with userAccountControl: 512.",
  ],
  async validate(ctx) {
    const vars = { username: "kw_sample_abcdefgh", password: generatePassword(), password_ad: "QQ==", users_dn: req(ctx.config, "usersDn", "Users DN"), expiration: isoUtc(ctx.now) };
    parseLdif(renderTemplate(field(ldapFields, ctx.config, "creationLdif"), vars, ldapRules));
    parseLdif(renderTemplate(field(ldapFields, ctx.config, "revocationLdif"), vars, ldapRules));
    await withLdap(ctx, async (c) => {
      if (!(await c.exists(vars.users_dn))) throw new DynamicError(`Users DN ${vars.users_dn} doesn't exist or isn't visible to the bind account.`);
    });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const expiresAt = addSeconds(ctx.now, ttl);
    const username = generateUsername(ctx.leaseId);
    const password = generatePassword();
    const vars = { username, password, password_ad: adPassword(password), users_dn: req(ctx.config, "usersDn", "Users DN"), expiration: isoUtc(expiresAt) };
    const recs = parseLdif(renderTemplate(field(ldapFields, ctx.config, "creationLdif"), vars, ldapRules));
    if (!recs.length) throw new DynamicError("Creation LDIF is empty.");
    try {
      await withLdap(ctx, (c) => applyLdif(c, recs, false));
    } catch (e) {
      await ldapDynamic.revoke(ctx, { externalId: username, meta: {} }).catch(() => {});
      throw driverError(e, "LDAP", [password]);
    }
    return { values: { username, password, dn: recs[0]!.dn }, externalId: username, meta: { dn: recs[0]!.dn }, expiresAt };
  },
  async revoke(ctx, lease) {
    const username = assertGenerated(lease.externalId);
    const vars = { username, password: "x".repeat(16), password_ad: "QQ==", users_dn: req(ctx.config, "usersDn", "Users DN"), expiration: isoUtc(ctx.now) };
    const recs = parseLdif(renderTemplate(field(ldapFields, ctx.config, "revocationLdif"), vars, ldapRules));
    await withLdap(ctx, (c) => applyLdif(c, recs, true));
  },
};

// ── GitHub (App installation access tokens) ────────────────────────────────

const ghFields: DynamicField[] = [
  { key: "appId", label: "App ID", required: true },
  { key: "installationId", label: "Installation ID", required: true },
  { key: "privateKey", label: "App private key (PEM)", type: "textarea", secret: true, required: true },
  { key: "repositories", label: "Repositories", help: "Optional: limit tokens to these repository names (comma separated)." },
  { key: "permissions", label: "Permissions (JSON)", type: "textarea", placeholder: '{ "contents": "read" }', help: "Optional: a subset of the app's permissions." },
  { key: "apiUrl", label: "API URL", default: "https://api.github.com", help: "For GitHub Enterprise Server: https://ghe.example.com/api/v3" },
];
const GH_HEADERS = { accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28" };

function gh(ctx: Ctx & { now: Date }) {
  const raw = field(ghFields, ctx.config, "apiUrl");
  const vendor = raw.replace(/\/+$/, "") === "https://api.github.com";
  const base = vendor ? "https://api.github.com" : checkUrl(raw, "selfhosted", "API URL");
  const policy: HostPolicy = vendor ? "vendor" : "selfhosted";
  const appId = req(ctx.config, "appId", "App ID");
  const inst = req(ctx.config, "installationId", "Installation ID");
  if (!/^\d+$/.test(appId) || !/^\d+$/.test(inst)) throw new DynamicError("App ID and Installation ID are numbers.");
  const key = req(ctx.credential, "privateKey", "App private key");
  const iat = Math.floor(ctx.now.getTime() / 1000) - 60;
  const jwt = () => signJwtRs256({ iat, exp: iat + 540, iss: appId }, key);
  return { base, policy, inst, key, jwt };
}

export const githubDynamic: DynamicEngine = {
  id: "github",
  name: "GitHub",
  category: "devtools",
  description: "GitHub App installation access tokens (max 1 hour), optionally narrowed to repositories and permissions; revoked early when the lease ends.",
  docsUrl: "https://docs.github.com/rest/apps/apps#create-an-installation-access-token-for-an-app",
  color: "#24292F",
  configFields: ghFields,
  outputs: [{ key: "token", label: "Installation token" }],
  setup: [
    "Create a GitHub App with only the permissions leases may need, install it on the repositories in question, and note the App ID and Installation ID.",
    "Generate a private key for the app and paste the PEM.",
    "Tokens last at most 1 hour (GitHub's limit); shorter leases are revoked early via DELETE /installation/token.",
  ],
  async validate(ctx) {
    const g = gh(ctx);
    if (ctx.config.permissions?.trim()) parseJson(ctx.config.permissions, "Permissions");
    await request(`${g.base}/app/installations/${g.inst}`, { policy: g.policy, headers: { ...GH_HEADERS, authorization: `Bearer ${g.jwt()}` } });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const g = gh(ctx);
    const repositories = list(ctx.config.repositories);
    const permissions = ctx.config.permissions?.trim() ? parseJson<Record<string, string>>(ctx.config.permissions, "Permissions") : undefined;
    const r = await request<{ token: string; expires_at: string }>(`${g.base}/app/installations/${g.inst}/access_tokens`, {
      method: "POST",
      policy: g.policy,
      headers: { ...GH_HEADERS, authorization: `Bearer ${g.jwt()}` },
      json: { ...(repositories.length ? { repositories } : {}), ...(permissions ? { permissions } : {}) },
    });
    const providerExp = new Date(r.data.expires_at);
    const expiresAt = minDate(addSeconds(ctx.now, ttl), providerExp);
    if (expiresAt === providerExp) log(ctx, `GitHub tokens last at most 1 hour; this one expires at ${r.data.expires_at}.`);
    return {
      values: { token: r.data.token },
      externalId: `ghs#${shortLeaseId(ctx.leaseId)}`,
      meta: { sealedToken: sealForRevoke(g.key, ctx.leaseId, r.data.token), providerExpiresAt: isoUtc(providerExp) },
      expiresAt,
    };
  },
  async revoke(ctx, lease) {
    const g = gh(ctx);
    const token = unsealOrExpired(ctx, g.key, lease.meta, "GitHub token");
    if (!token) return;
    // 401 = token already revoked or expired.
    await request(`${g.base}/installation/token`, { method: "DELETE", policy: g.policy, headers: { ...GH_HEADERS, authorization: `Bearer ${token}` }, okStatuses: [401, 404] });
  },
};

// ── Tailscale (auth keys) ─────────────────────────────────────────────────

const tsFields: DynamicField[] = [
  { key: "tailnet", label: "Tailnet", default: "-", help: "“-” means the tailnet of the API key / OAuth client." },
  { key: "apiKey", label: "API access token", type: "password", secret: true, help: "Or use an OAuth client below (recommended)." },
  { key: "oauthClientId", label: "OAuth client ID" },
  { key: "oauthClientSecret", label: "OAuth client secret", type: "password", secret: true, help: "Needs the auth_keys scope; keys it creates must carry tags." },
  { key: "tags", label: "Device tags", placeholder: "tag:ci", help: "Comma separated. Required with an OAuth client." },
  { key: "reusable", label: "Reusable", type: "select", default: "false", options: [{ value: "false", label: "Single use" }, { value: "true", label: "Reusable" }] },
  { key: "ephemeral", label: "Ephemeral devices", type: "select", default: "true", options: [{ value: "true", label: "Yes — devices are removed when they go offline" }, { value: "false", label: "No" }] },
  { key: "preauthorized", label: "Pre-authorized", type: "select", default: "true", options: [{ value: "true", label: "Yes" }, { value: "false", label: "No (needs admin approval)" }] },
];
const TS = "https://api.tailscale.com/api/v2";

async function tsAuth(ctx: Ctx): Promise<Record<string, string>> {
  const secret = ctx.credential.oauthClientSecret?.trim();
  if (secret) {
    const r = await request<{ access_token: string }>(`${TS}/oauth/token`, { method: "POST", form: { client_id: req(ctx.config, "oauthClientId", "OAuth client ID"), client_secret: secret, grant_type: "client_credentials" }, redact: [secret] });
    return { authorization: `Bearer ${r.data.access_token}` };
  }
  return { authorization: `Bearer ${req(ctx.credential, "apiKey", "API access token")}` };
}
const tailnet = (ctx: Ctx) => {
  const t = field(tsFields, ctx.config, "tailnet");
  if (!/^[A-Za-z0-9.@_-]+$/.test(t)) throw new DynamicError("Tailnet name isn't valid.");
  return encodeURIComponent(t);
};

export const tailscaleDynamic: DynamicEngine = {
  id: "tailscale",
  name: "Tailscale",
  category: "devtools",
  description: "Tailscale auth keys that expire with the lease (expirySeconds) and are deleted when it ends.",
  docsUrl: "https://tailscale.com/api#tag/keys/POST/tailnet/{tailnet}/keys",
  color: "#242424",
  configFields: tsFields,
  outputs: [{ key: "authKey", label: "Auth key" }],
  setup: [
    "Create an OAuth client (Settings → OAuth clients) with only the auth_keys write scope and the tags leases may use.",
    "Revoking an auth key stops new devices joining; devices already joined stay unless they're ephemeral.",
  ],
  async validate(ctx) {
    if (ctx.credential.oauthClientSecret?.trim() && !list(ctx.config.tags).length) throw new DynamicError("Keys created by an OAuth client must have tags.");
    await request(`${TS}/tailnet/${tailnet(ctx)}/keys`, { headers: await tsAuth(ctx) });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const tags = list(ctx.config.tags);
    if (tags.some((t) => !/^tag:[A-Za-z0-9-]+$/.test(t))) throw new DynamicError("Tags must look like tag:name.");
    const r = await request<{ id: string; key: string; expires?: string }>(`${TS}/tailnet/${tailnet(ctx)}/keys`, {
      method: "POST",
      headers: await tsAuth(ctx),
      json: {
        capabilities: { devices: { create: { reusable: field(tsFields, ctx.config, "reusable") === "true", ephemeral: field(tsFields, ctx.config, "ephemeral") === "true", preauthorized: field(tsFields, ctx.config, "preauthorized") === "true", tags } } },
        expirySeconds: ttl,
        description: `keysquid lease ${shortLeaseId(ctx.leaseId)}`,
      },
    });
    return { values: { authKey: r.data.key }, externalId: r.data.id, meta: {}, expiresAt: r.data.expires ? new Date(r.data.expires) : addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    if (!/^[A-Za-z0-9]+$/.test(lease.externalId)) throw new DynamicError("Key id isn't valid.");
    const r = await request(`${TS}/tailnet/${tailnet(ctx)}/keys/${lease.externalId}`, { method: "DELETE", headers: await tsAuth(ctx), okStatuses: [404] });
    if (r.status === 404) log(ctx, "Key is already gone.");
  },
};

// ── TOTP (codes from a stored seed) ──────────────────────────────────────

const totpFields: DynamicField[] = [
  { key: "secret", label: "Seed (base32) or otpauth:// URL", type: "password", secret: true, required: true },
  { key: "algorithm", label: "Algorithm", type: "select", default: "SHA1", options: ["SHA1", "SHA256", "SHA512"].map((a) => ({ value: a, label: a })), help: "Ignored when an otpauth:// URL is given." },
  { key: "digits", label: "Digits", type: "number", default: "6" },
  { key: "period", label: "Period (seconds)", type: "number", default: "30" },
];

function totpOf(ctx: Ctx): TOTP {
  const s = req(ctx.credential, "secret", "Seed");
  if (s.startsWith("otpauth://")) {
    let otp: unknown;
    try {
      otp = URI.parse(s);
    } catch {
      throw new DynamicError("The otpauth:// URL couldn't be parsed.");
    }
    if (!(otp instanceof TOTP)) throw new DynamicError("The otpauth:// URL must be a TOTP (not HOTP) URL.");
    return otp;
  }
  const alg = field(totpFields, ctx.config, "algorithm");
  if (!["SHA1", "SHA256", "SHA512"].includes(alg)) throw new DynamicError("Algorithm must be SHA1, SHA256 or SHA512.");
  let secret: Secret;
  try {
    secret = Secret.fromBase32(s.replace(/\s+/g, "").toUpperCase());
  } catch {
    throw new DynamicError("Seed isn't valid base32.");
  }
  return new TOTP({ secret, algorithm: alg, digits: intIn(ctx.config.digits, 6, 6, 10, "Digits"), period: intIn(ctx.config.period, 30, 10, 300, "Period") });
}

export const totpDynamic: DynamicEngine = {
  id: "totp",
  name: "TOTP",
  category: "other",
  description: "One-time codes generated from a stored TOTP seed, so the seed itself is never handed out.",
  docsUrl: "https://datatracker.ietf.org/doc/html/rfc6238",
  color: "#6B7280",
  configFields: totpFields,
  outputs: [
    { key: "code", label: "Code" },
    { key: "secondsRemaining", label: "Seconds remaining" },
  ],
  setup: ["Paste the base32 seed (or the otpauth:// URL from the QR code) when enrolling the account's authenticator.", "The lease is the code's validity window; revoking is a no-op."],
  async validate(ctx) {
    totpOf(ctx).generate({ timestamp: ctx.now.getTime() });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const otp = totpOf(ctx);
    const ms = ctx.now.getTime();
    const periodEnd = new Date((Math.floor(ms / 1000 / otp.period) + 1) * otp.period * 1000);
    const expiresAt = minDate(addSeconds(ctx.now, ttl), periodEnd);
    return {
      values: { code: otp.generate({ timestamp: ms }), secondsRemaining: String(Math.max(0, Math.round((periodEnd.getTime() - ms) / 1000))) },
      externalId: `totp#${shortLeaseId(ctx.leaseId)}`,
      meta: {},
      expiresAt,
    };
  },
  async revoke() {
    /* codes expire on their own */
  },
};

// ── OAuth 2.0 client credentials (RFC 6749 §4.4, revoke via RFC 7009) ────

const oauthFields: DynamicField[] = [
  { key: "tokenUrl", label: "Token endpoint", required: true, placeholder: "https://auth.example.com/oauth2/token" },
  { key: "clientId", label: "Client ID", required: true },
  { key: "clientSecret", label: "Client secret", type: "password", secret: true, required: true },
  { key: "authMethod", label: "Client authentication", type: "select", default: "client_secret_basic", options: [{ value: "client_secret_basic", label: "HTTP Basic (client_secret_basic)" }, { value: "client_secret_post", label: "Form body (client_secret_post)" }] },
  { key: "scope", label: "Scope", placeholder: "Optional, space separated" },
  { key: "audience", label: "Audience", placeholder: "Optional (Auth0, Okta…)" },
  { key: "resource", label: "Resource", placeholder: "Optional (RFC 8707)" },
  { key: "revocationUrl", label: "Revocation endpoint", placeholder: "Optional: https://auth.example.com/oauth2/revoke", help: "If set, tokens are revoked when the lease ends (RFC 7009)." },
];

function oauthClient(ctx: Ctx): { headers: Record<string, string>; form: Record<string, string>; secret: string } {
  const id = req(ctx.config, "clientId", "Client ID");
  const secret = req(ctx.credential, "clientSecret", "Client secret");
  // RFC 6749 §2.3.1: form-urlencode id/secret before Basic encoding.
  const enc = (s: string) => encodeURIComponent(s).replace(/%20/g, "+");
  return field(oauthFields, ctx.config, "authMethod") === "client_secret_post"
    ? { headers: {}, form: { client_id: id, client_secret: secret }, secret }
    : { headers: { authorization: basicAuth(enc(id), enc(secret)) }, form: {}, secret };
}

export const oauth2Dynamic: DynamicEngine = {
  id: "oauth2",
  name: "OAuth 2.0 client credentials",
  category: "identity",
  description: "Access tokens minted with the client-credentials grant from any OAuth 2.0 server, revoked at lease end when the server supports RFC 7009.",
  docsUrl: "https://datatracker.ietf.org/doc/html/rfc6749#section-4.4",
  color: "#EB5424",
  configFields: oauthFields,
  outputs: [
    { key: "accessToken", label: "Access token" },
    { key: "tokenType", label: "Token type" },
    { key: "scope", label: "Granted scope" },
  ],
  setup: ["Register a confidential client with only the scopes leases need and the client_credentials grant.", "Set the revocation endpoint if your server supports RFC 7009; otherwise tokens live until their own expiry."],
  async validate(ctx) {
    checkUrl(req(ctx.config, "tokenUrl", "Token endpoint"), "public", "Token endpoint");
    if (ctx.config.revocationUrl?.trim()) checkUrl(ctx.config.revocationUrl, "public", "Revocation endpoint");
    oauthClient(ctx);
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const tokenUrl = checkUrl(req(ctx.config, "tokenUrl", "Token endpoint"), "public", "Token endpoint");
    const c = oauthClient(ctx);
    const form: Record<string, string> = { grant_type: "client_credentials", ...c.form };
    for (const k of ["scope", "audience", "resource"]) if (ctx.config[k]?.trim()) form[k] = ctx.config[k]!.trim();
    const r = await request<{ access_token?: string; token_type?: string; expires_in?: number | string; scope?: string }>(tokenUrl, { method: "POST", policy: "public", headers: c.headers, form, redact: [c.secret] });
    if (!r.data.access_token) throw new DynamicError("Token endpoint returned no access_token.");
    const lifetime = Number(r.data.expires_in);
    const providerExp = Number.isFinite(lifetime) && lifetime > 0 ? addSeconds(ctx.now, lifetime) : null;
    const revocable = !!ctx.config.revocationUrl?.trim();
    let expiresAt = addSeconds(ctx.now, ttl);
    if (providerExp && (!revocable || providerExp < expiresAt)) expiresAt = providerExp;
    if (!revocable && !providerExp) log(ctx, "The server didn't say when the token expires and has no revocation endpoint configured.");
    return {
      values: { accessToken: r.data.access_token, tokenType: r.data.token_type ?? "Bearer", scope: r.data.scope ?? form.scope ?? "" },
      externalId: `oauth#${shortLeaseId(ctx.leaseId)}`,
      meta: { ...(revocable ? { sealedToken: sealForRevoke(c.secret, ctx.leaseId, r.data.access_token) } : {}), ...(providerExp ? { providerExpiresAt: isoUtc(providerExp) } : {}) },
      expiresAt,
    };
  },
  async revoke(ctx, lease) {
    const url = ctx.config.revocationUrl?.trim();
    if (!url || !lease.meta.sealedToken) return log(ctx, "No revocation endpoint; the token expires on its own.");
    const c = oauthClient(ctx);
    const token = unsealOrExpired(ctx, c.secret, lease.meta, "OAuth token");
    if (!token) return;
    // RFC 7009 §2.2: the server answers 200 even for tokens that are already invalid.
    await request(checkUrl(url, "public", "Revocation endpoint"), { method: "POST", policy: "public", headers: c.headers, form: { token, token_type_hint: "access_token", ...c.form }, redact: [c.secret, token] });
  },
};

export const identityEngines = [gcpIamDynamic, azureEntraIdDynamic, kubernetesDynamic, ldapDynamic, githubDynamic, tailscaleDynamic, totpDynamic, oauth2Dynamic];
