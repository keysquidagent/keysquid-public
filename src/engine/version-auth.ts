import { createHash, createHmac, hkdfSync, timingSafeEqual } from "node:crypto";
import { canonical } from "@/lib/approvals/core";
import type { VersionRow } from "./store";

/**
 * Version tags: the agent's own signature on the key versions it creates.
 *
 * Anyone with the agent's PUBLIC key can seal a value to it, and the control
 * plane has that key. So "it decrypts" doesn't mean "the agent made it". Each
 * version the agent mints (or distributes after the owner approved a pasted
 * key) gets an HMAC, keyed from the agent's private key, over the row's id,
 * the ciphertext, the provider key ID and its metadata. Before the agent
 * revokes a key ID, restores a value during rollback or serves one through
 * the gateway, it checks the tag. A forged or edited row has no valid tag.
 */

export type TaggedFields = Pick<VersionRow, "id" | "secretId" | "valueSealed" | "externalId" | "externalMeta">;

export type KvTagged = { id: string; projectId: string; env: string; path: string; key: string; valueSealed: string };

export type VersionAuth = {
  tag(v: TaggedFields): string;
  ok(v: TaggedFields & { valueTag?: string | null }): boolean;
  /** Secrets-manager values written through the agent by a machine identity it authorised. */
  kvTag(r: KvTagged): string;
  kvOk(r: KvTagged & { valueTag?: string | null }): boolean;
  /** Refuse untagged versions (on when the owner pinned approvers: the control plane is untrusted). */
  strict: boolean;
  /** Generic agent MAC for rows the agent writes and later acts on (e.g. dynamic leases). */
  mac?(label: string, data: unknown): string;
};

export function makeVersionAuth(agentPrivateKeyB64u: string, strict: boolean): VersionAuth {
  const key = Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-version"), Buffer.from("keywheel/version-tag/v1"), 32));
  const tag = (v: TaggedFields) => {
    if (!v.valueSealed) throw new Error("can't tag a version without a value");
    const body = canonical({
      s: v.secretId,
      v: v.id,
      d: createHash("sha256").update(v.valueSealed).digest("hex"),
      e: v.externalId ?? "",
      m: sanitizeMeta(v.externalMeta),
    });
    return createHmac("sha256", key).update(body).digest("base64url");
  };
  const kvKey = Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-kv"), Buffer.from("keywheel/kv-tag/v1"), 32));
  const kvTag = (r: KvTagged) =>
    createHmac("sha256", kvKey)
      .update(canonical({ i: r.id, p: r.projectId, e: r.env, path: r.path, k: r.key, d: createHash("sha256").update(r.valueSealed).digest("hex") }))
      .digest("base64url");
  const macKey = Buffer.from(hkdfSync("sha256", Buffer.from(agentPrivateKeyB64u, "base64url"), Buffer.from("keywheel-mac"), Buffer.from("keywheel/agent-mac/v1"), 32));
  return {
    strict,
    mac: (label: string, data: unknown) => createHmac("sha256", macKey).update(canonical({ l: label, d: data })).digest("base64url"),
    kvTag,
    kvOk(r) {
      if (!r.valueTag) return false;
      const want = Buffer.from(kvTag(r));
      const got = Buffer.from(r.valueTag);
      return want.length === got.length && timingSafeEqual(want, got);
    },
    tag,
    ok(v) {
      if (!v.valueSealed || !v.valueTag) return false;
      const want = Buffer.from(tag(v));
      const got = Buffer.from(v.valueTag);
      return want.length === got.length && timingSafeEqual(want, got);
    },
  };
}

/** The exact metadata shape stored for a version (the agent API applies the same limits). */
export function sanitizeMeta(m: unknown): Record<string, string> {
  if (!m || typeof m !== "object" || Array.isArray(m)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(m).slice(0, 30)) out[k.slice(0, 60)] = String(v).slice(0, 500);
  return out;
}
