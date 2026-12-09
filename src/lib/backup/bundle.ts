import { createHash } from "node:crypto";
import { gunzipSync, gzipSync } from "node:zlib";

/**
 * Keysquid backup bundle, format "keysquid-backup" v1. Documented for the
 * offline recovery CLI in recover/FORMAT.md. Everything secret in it is ciphertext exactly as
 * Keysquid stores it; the bundle adds where each value came from, the
 * context (AAD) it was sealed with, readable labels, and whatever wrapped
 * workspace-key blobs Keysquid stores. It never contains a private key or
 * plaintext.
 *
 * The file is gzip(JSON). `digest` is "sha256:" + hex SHA-256 of the canonical
 * JSON (sorted keys, no whitespace) of the bundle without `digest`. It catches
 * truncation and corruption; it is not a signature (see the format doc).
 *
 * Pure apart from node:crypto and node:zlib, so the agent, scripts, tests and
 * the recovery CLI can all use it.
 */

export const BUNDLE_FORMAT = "keysquid-backup";
export const BUNDLE_VERSION = 1;

export type ItemKind =
  | "integration" // provider connection credential
  | "destination" // platform connection credential
  | "secret_version" // a rotated key's value
  | "kv" // a secrets-manager value (current)
  | "kv_version" // a secrets-manager value (history)
  | "dynamic" // dynamic-secret admin connection
  | "ca" // X.509 CA private key
  | "ssh_ca" // SSH CA private key
  | "kms" // one version of a KMS key
  | "pam" // PAM resource connection
  | "pam_rotated" // PAM credential after a rotation (sealed by the agent to itself)
  | "vault"; // Agent Vault service config + credential

export type Label = string | number | boolean | null;

export type BundleItem = {
  kind: ItemKind;
  /** Source table, column and row id. For KMS keys `id` is "<keyId>:<version>". */
  table: string;
  column: string;
  id: string;
  /** The context string the value was sealed with (AAD). Needed to open it. */
  aad: string;
  /** Ciphertext exactly as stored. Opaque here: vault v1 or a later format. */
  ct: string;
  /** Readable, unauthenticated metadata (names, paths, versions). */
  labels: Record<string, Label>;
  /** "live", or "trash" (deleted, still restorable in Keysquid). */
  source: "live" | "trash";
  /** Soft-deleted (still in the bundle so a deletion can be undone from the backup). */
  deleted?: boolean;
};

/** A public key values may be sealed to (one per agent the workspace ever activated). */
export type Recipient = { kind: "agent"; agentId: string; name: string; status: string; publicKey: string; keyId: string | null; fingerprint: string | null; activatedAt: string | null };

/**
 * A wrapped copy of the workspace private key, opaque here.
 * `format` names its documented format; `blob` is the stored value as text.
 */
export type KeyBlob = { id: string; holder: string; format: string; keyId?: string | null; blob: string; meta?: Record<string, unknown> };

export type Bundle = {
  format: typeof BUNDLE_FORMAT;
  version: typeof BUNDLE_VERSION;
  workspace: { id: string; name: string };
  createdAt: string;
  producer: { kind: "agent" | "server"; agentId?: string; agentVersion?: string; serverVersion?: string };
  recipients: Recipient[];
  /** The signed keyset (holders + workspace public key), opaque; null when the workspace has none. */
  keyset: unknown | null;
  keyBlobs: KeyBlob[];
  items: BundleItem[];
  counts: Record<string, number>;
  digest: string;
};

export type BundleBody = Omit<Bundle, "digest" | "counts" | "format" | "version">;

/** Canonical JSON: object keys sorted, no whitespace, undefined dropped. */
export function canonical(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v ?? null);
  if (Array.isArray(v)) return `[${v.map((x) => (x === undefined ? "null" : canonical(x))).join(",")}]`;
  const o = v as Record<string, unknown>;
  return `{${Object.keys(o)
    .filter((k) => o[k] !== undefined)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
    .join(",")}}`;
}

export function digestOf(b: Omit<Bundle, "digest">): string {
  return "sha256:" + createHash("sha256").update(canonical(b), "utf8").digest("hex");
}

export function countItems(items: BundleItem[]): Record<string, number> {
  const c: Record<string, number> = {};
  for (const i of items) c[i.kind] = (c[i.kind] ?? 0) + 1;
  return c;
}

export function makeBundle(input: BundleBody): Bundle {
  // JSON-safe first (e.g. a Date in a key blob's meta), so the digest survives a round trip through the file.
  const body = JSON.parse(JSON.stringify(input)) as BundleBody;
  const items = [...body.items].sort((a, b) => (a.kind + a.table + a.id + a.column).localeCompare(b.kind + b.table + b.id + b.column));
  const b: Omit<Bundle, "digest"> = { format: BUNDLE_FORMAT, version: BUNDLE_VERSION, ...body, items, counts: countItems(items) };
  return { ...b, digest: digestOf(b) };
}

/** Throws unless this is a well-formed v1 bundle whose digest matches. */
export function verifyBundle(v: unknown): Bundle {
  const b = v as Bundle;
  if (!b || typeof b !== "object" || b.format !== BUNDLE_FORMAT) throw new Error("not a Keysquid backup bundle");
  if (b.version !== BUNDLE_VERSION) throw new Error(`unsupported bundle version ${String(b.version)}`);
  if (!Array.isArray(b.items) || !Array.isArray(b.keyBlobs) || !Array.isArray(b.recipients) || !b.workspace?.id) throw new Error("malformed bundle");
  for (const i of b.items) if (typeof i.ct !== "string" || typeof i.aad !== "string" || typeof i.id !== "string" || typeof i.kind !== "string") throw new Error("malformed bundle item");
  const { digest, ...rest } = b;
  if (digest !== digestOf(rest)) throw new Error("bundle digest mismatch (corrupted or edited)");
  return b;
}

export function encodeBundle(b: Bundle): Buffer {
  return gzipSync(Buffer.from(JSON.stringify(b), "utf8"), { level: 9 });
}

export function decodeBundle(buf: Buffer): Bundle {
  const raw = buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b ? gunzipSync(buf) : buf;
  return verifyBundle(JSON.parse(raw.toString("utf8")));
}

/** Object name in the customer's bucket: sorts by time, never overwrites. */
export function objectName(prefix: string, workspaceId: string, at: Date): string {
  const p = prefix.replace(/^\/+|\/+$/g, "");
  const stamp = at.toISOString().replace(/[:-]|\.\d{3}/g, "");
  return `${p ? p + "/" : ""}keysquid-backup-${workspaceId}-${stamp}.json.gz`;
}

// ── Extraction: sealed values out of rows (live, or snapshots in the Trash) ──

type Row = Record<string, unknown>;
const s = (v: unknown) => (v === null || v === undefined ? null : String(v));
const has = (v: unknown): v is string => typeof v === "string" && v.length > 0;

export type Lookups = {
  /** project id → slug */
  projects?: Map<string, string>;
  /** rotated-secret id → name */
  secrets?: Map<string, string>;
};

/**
 * The sealed values in one row of `table` (snake_case keys, as Postgres'
 * to_jsonb gives them). Tables without sealed values give nothing.
 */
export function extractItems(table: string, r: Row, source: "live" | "trash", look: Lookups = {}): BundleItem[] {
  const t = table.replace(/^public\./, "").replace(/"/g, "");
  const id = s(r.id) ?? "";
  const out: BundleItem[] = [];
  const add = (kind: ItemKind, column: string, aad: string, labels: Record<string, Label>, deleted?: boolean, itemId = id) => {
    const ct = r[column];
    if (!has(ct)) return;
    out.push({ kind, table: t, column, id: itemId, aad, ct, labels, source, ...(deleted || source === "trash" ? { deleted: true } : {}) });
  };
  const project = (pid: unknown) => (pid ? look.projects?.get(String(pid)) ?? null : null);
  switch (t) {
    case "integrations":
      add("integration", "credential_sealed", `integration:${id}:credential`, { provider: s(r.provider), name: s(r.name) }, !!r.deleted_at);
      break;
    case "destinations":
      add("destination", "credential_sealed", `destination:${id}:credential`, { platform: s(r.platform), name: s(r.name) });
      break;
    case "secret_versions":
      add("secret_version", "value_sealed", `secret:${s(r.secret_id)}:version:${id}`, { secretId: s(r.secret_id), secret: look.secrets?.get(String(r.secret_id)) ?? null, state: s(r.state), hint: s(r.hint), externalId: s(r.external_id) });
      break;
    case "kv_secrets":
      add("kv", "value_sealed", `kv:${id}`, { projectId: s(r.project_id), project: project(r.project_id), env: s(r.env), path: s(r.path), key: s(r.key), version: Number(r.version ?? 0), personal: !!r.owner_user_id }, !!r.deleted_at);
      break;
    case "kv_secret_versions":
      add("kv_version", "value_sealed", `kv:${s(r.secret_id)}`, { secretId: s(r.secret_id), key: s(r.key), version: Number(r.version ?? 0) });
      break;
    case "dynamic_secrets":
      add("dynamic", "credential_sealed", `dynamic:${id}`, { projectId: s(r.project_id), project: project(r.project_id), env: s(r.env), path: s(r.path), name: s(r.name), engine: s(r.engine) });
      break;
    case "cert_authorities": {
      const ssh = r.kind === "ssh";
      add(ssh ? "ssh_ca" : "ca", "key_sealed", `${ssh ? "ssh-ca" : "ca"}:${id}`, { name: s(r.name), type: s(r.type), subject: s(r.subject), keyAlgorithm: s(r.key_algorithm), certificate: s(r.certificate), publicKey: s(r.public_key), projectId: s(r.project_id) });
      break;
    }
    case "kms_keys": {
      const versions = Array.isArray(r.versions) ? (r.versions as Row[]) : [];
      for (const v of versions) {
        if (!has(v.sealed)) continue;
        const n = Number(v.version);
        out.push({ kind: "kms", table: t, column: "versions", id: `${id}:${n}`, aad: `kms:${id}:${n}`, ct: v.sealed, labels: { keyId: id, name: s(r.name), algorithm: s(r.algorithm), usage: s(r.usage), version: n, current: n === Number(r.current_version), publicKey: s(v.publicKey) }, source, ...(source === "trash" ? { deleted: true } : {}) });
      }
      break;
    }
    case "pam_resources": {
      const labels = { projectId: s(r.project_id), project: project(r.project_id), name: s(r.name), kind: s(r.kind), host: s(r.host), port: Number(r.port ?? 0), username: s(r.username) };
      add("pam", "connection_sealed", `pam:${id}`, labels);
      add("pam_rotated", "rotated_sealed", `pam-rot:${id}`, labels);
      break;
    }
    case "vault_services":
      add("vault", "config_sealed", `vault:${id}`, { name: s(r.name), kind: s(r.kind), host: s(r.host) });
      break;
  }
  return out;
}

/** Tables extractItems understands (what the collector reads live). */
export const SEALED_TABLES = ["integrations", "destinations", "secret_versions", "kv_secrets", "kv_secret_versions", "dynamic_secrets", "cert_authorities", "kms_keys", "pam_resources", "vault_services"] as const;

/**
 * The same data in the offline-recovery export format
 * (read by recover/keysquid-recover.mjs). Lossless for what
 * the CLI needs: keyset chain, wraps, and every item with its context.
 */
export function toRecoveryExport(b: Bundle) {
  return {
    format: "keysquid-export/v1",
    workspaceId: b.workspace.id,
    exportedAt: b.createdAt,
    keysets: Array.isArray(b.keyset) ? b.keyset : [],
    wraps: b.keyBlobs.filter((k) => k.format === "ws2-keyring-wrap/v1").map((k) => ({ epoch: Number(k.meta?.epoch ?? k.keyId), holder: k.holder, blob: k.blob })),
    items: b.items.map((i) => ({ table: i.table, id: i.id, column: i.column, context: i.aad, label: itemLabel(i), sealed: i.ct })),
  };
}

export function itemLabel(i: BundleItem): string {
  const l = i.labels;
  if (i.kind === "kv" || i.kind === "kv_version") return `${l.project ?? l.projectId ?? l.secretId ?? ""} ${l.env ?? ""}:${l.path ?? ""}${l.path === "/" ? "" : "/"}${l.key ?? ""}${i.kind === "kv_version" ? ` v${l.version}` : ""}`.trim();
  return [i.kind, l.name ?? l.secret ?? l.key ?? "", l.version !== undefined && i.kind === "kms" ? `v${l.version}` : ""].filter(Boolean).join(" ");
}
