export type DynamicField = {
  key: string;
  label: string;
  type?: "text" | "password" | "textarea" | "number" | "select";
  /** Stored in the sealed `credential` blob instead of plain `config`. */
  secret?: boolean;
  required?: boolean;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
  default?: string;
};

export type LeaseCtx = {
  /** Non-secret connection settings (fields without `secret`). */
  config: Record<string, string>;
  /** Secret connection settings (fields with `secret: true`). */
  credential: Record<string, string>;
  ttlSeconds: number;
  leaseId: string;
  now: Date;
  /** Progress messages. Never passed secret material. */
  log?: (msg: string) => void;
};

export type Lease = {
  /** Output values, keyed by DynamicEngine.outputs[].key. */
  values: Record<string, string>;
  /** Provider-side id of the credential (username, key id…), used by revoke. */
  externalId: string;
  /** Anything revoke/renew needs. Never plaintext secret material. */
  meta: Record<string, string>;
  /** When Keysquid must revoke the lease (or when the provider expires it on its own). */
  expiresAt: Date;
};

export interface DynamicEngine {
  id: string;
  name: string;
  category: "database" | "cloud" | "messaging" | "identity" | "devtools" | "other";
  description: string;
  docsUrl: string;
  color: string;
  beta?: boolean;
  /** Admin connection settings; fields with secret:true go in `credential`. */
  configFields: DynamicField[];
  outputs: { key: string; label: string }[];
  /** Least-privilege setup steps for the admin credential. */
  setup: string[];
  validate(ctx: Omit<LeaseCtx, "ttlSeconds" | "leaseId">): Promise<void>;
  create(ctx: LeaseCtx): Promise<Lease>;
  /** Must be idempotent: a credential that's already gone counts as revoked. */
  revoke(ctx: Omit<LeaseCtx, "ttlSeconds">, lease: { externalId: string; meta: Record<string, string> }): Promise<void>;
  renew?(ctx: LeaseCtx, lease: { externalId: string; meta: Record<string, string> }): Promise<{ expiresAt: Date }>;
}

/** Engines from Infisical's list that Keysquid deliberately doesn't ship yet. */
export type SkippedDynamicEngine = { id: string; name: string; reason: string };
