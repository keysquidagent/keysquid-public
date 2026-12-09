import { ctx as vctx } from "../crypto/vault";
import { pamCtx } from "../../engine/pam-types";
import { vaultCtx } from "../../engine/vault-types";

/**
 * Every column that holds ciphertext sealed to the workspace key, and the
 * exact context (AEAD associated data) each value is bound to. Shared by the
 * server (listing rows for re-seal and export) and the agent (which computes
 * the context itself from the row's own fields, never from a server string).
 *
 * Not listed on purpose: workspaces.alert_webhook_url_sealed (sealed to
 * Keysquid's worker key, not the workspace) and jobs payloads (in-flight,
 * readable through the retiring key for its whole 30-day window).
 */

export const SEALED_KINDS = ["integration", "destination", "version", "kv", "kv_history", "change", "dynamic", "ca", "kms", "pam", "pam_rotated", "pam_recording", "vault_service"] as const;
export type SealedKind = (typeof SEALED_KINDS)[number];
/** One re-sealed value to write back (the agent sends these; src/lib/keys/sealed-db.ts applies them). */
export type ResealUpdate = { kind: SealedKind; id: string; index?: number; old: string; sealed: string; tag?: string | null };

/** A sealed value plus the row fields its context and tag need. `index` is the element of a jsonb array. */
export type SealedItem = {
  kind: SealedKind;
  id: string;
  sealed: string;
  index?: number;
  secretId?: string;
  version?: number;
  caKind?: "x509" | "ssh";
  sessionId?: string;
  seq?: number;
  /** Version or KV tag currently stored (re-computed on re-seal when it verified). */
  tag?: string | null;
  kv?: { projectId: string; env: string; path: string; key: string };
  /** secret_versions: the provider key id and metadata the version tag covers. */
  externalId?: string | null;
  externalMeta?: Record<string, string> | null;
  /** Display only (export bundle). */
  label?: string;
};

export const TABLE_OF: Record<SealedKind, { table: string; column: string }> = {
  integration: { table: "integrations", column: "credential_sealed" },
  destination: { table: "destinations", column: "credential_sealed" },
  version: { table: "secret_versions", column: "value_sealed" },
  kv: { table: "kv_secrets", column: "value_sealed" },
  kv_history: { table: "kv_secret_versions", column: "value_sealed" },
  change: { table: "change_requests", column: "changes" },
  dynamic: { table: "dynamic_secrets", column: "credential_sealed" },
  ca: { table: "cert_authorities", column: "key_sealed" },
  kms: { table: "kms_keys", column: "versions" },
  pam: { table: "pam_resources", column: "connection_sealed" },
  pam_rotated: { table: "pam_resources", column: "rotated_sealed" },
  pam_recording: { table: "pam_recording_chunks", column: "sealed" },
  vault_service: { table: "vault_services", column: "config_sealed" },
};

const need = <T>(v: T | undefined | null, what: string): T => {
  if (v === undefined || v === null || v === ("" as unknown as T)) throw new Error(`sealed item is missing ${what}`);
  return v;
};

/** The context a value of this kind was sealed under (must match the code that sealed it). */
export function contextOf(it: SealedItem): string {
  switch (it.kind) {
    case "integration":
      return vctx.integration(it.id);
    case "destination":
      return vctx.destination(it.id);
    case "version":
      return vctx.version(need(it.secretId, "secretId"), it.id);
    case "kv":
      return vctx.kv(it.id);
    case "kv_history":
    case "change":
      return vctx.kv(need(it.secretId, "secretId"));
    case "dynamic":
      return vctx.dynamic(it.id);
    case "ca":
      return need(it.caKind, "caKind") === "ssh" ? vctx.sshCa(it.id) : vctx.ca(it.id);
    case "kms":
      return vctx.kms(it.id, need(it.version, "version"));
    case "pam":
      return pamCtx.resource(it.id);
    case "pam_rotated":
      return pamCtx.rotated(it.id);
    case "pam_recording":
      return pamCtx.recording(need(it.sessionId, "sessionId"), need(it.seq, "seq"));
    case "vault_service":
      return vaultCtx(it.id);
  }
}

/** Every sealed-value format that starts with `version || kid` (v1 classical, v2 0.5.0 hybrid, v3 0.5.1 hybrid). */
export const SEALED_VERSIONS = [1, 2, 3] as const;

/** The first 12 base64url characters of a ciphertext encode exactly `version || kid` (9 bytes). Default v1. */
export function kidPrefix(kidHex: string, version: number = 1): string {
  if (!/^[0-9a-f]{16}$/.test(kidHex)) throw new Error("kid must be 16 hex characters");
  return Buffer.concat([Buffer.from([version]), Buffer.from(kidHex, "hex")]).toString("base64url");
}

/** The prefixes of every format for these key ids (re-sealing after a rekey must find v2/v3 values too). */
export const kidPrefixesAll = (kids: string[], versions: readonly number[] = SEALED_VERSIONS) => kids.flatMap((k) => versions.map((v) => kidPrefix(k, v)));

export function kidOfSealed(sealed: string): string | null {
  if (typeof sealed !== "string" || sealed.length < 12) return null;
  try {
    const b = Buffer.from(sealed.slice(0, 12), "base64url");
    return b.length === 9 && (SEALED_VERSIONS as readonly number[]).includes(b[0]!) ? b.subarray(1).toString("hex") : null;
  } catch {
    return null;
  }
}

/** Stable reference for progress/skip lists. */
export const itemRef = (it: Pick<SealedItem, "kind" | "id" | "index">) => `${it.kind}:${it.id}${it.index !== undefined ? `#${it.index}` : ""}`;
