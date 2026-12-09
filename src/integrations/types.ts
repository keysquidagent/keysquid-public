export type Field = {
  key: string;
  label: string;
  type?: "text" | "password" | "textarea" | "select" | "url" | "number";
  /** Stored in the sealed credential blob instead of plain config. */
  secret?: boolean;
  required?: boolean;
  placeholder?: string;
  help?: string;
  options?: { value: string; label: string }[];
  default?: string;
};

export type Logger = (step: string, detail?: string) => void;

export type ProviderContext = {
  /** Fields marked `secret` (decrypted inside the worker only). */
  credential: Record<string, string>;
  /** Non-secret integration-level config. */
  config: Record<string, string>;
  /** Per managed-secret config. */
  secretConfig: Record<string, string>;
  log: Logger;
  /** Stable, unique, human readable name for newly created credentials. */
  newKeyName: string;
  /** The currently active version, if any (never contains secret values). */
  previous?: { externalId: string; meta: Record<string, string> };
  /**
   * Values of the currently active version. Only set for providers with `usesCurrentValue`
   * (a credential that is rotated with itself, e.g. a LinkedIn app secret), only inside the
   * customer's agent, and only for a version this agent made or distributed.
   */
  current?: Record<string, string>;
  /** Limits the user set for this key (see ProviderLimits). Create-time-only limits are read from here. */
  limits?: Record<string, string>;
};

export type CreatedCredential = {
  /** Output values, keyed by ProviderDefinition.outputs[].key */
  values: Record<string, string>;
  /** The provider's id for this credential, used later to revoke it. */
  externalId: string;
  /** Anything else revoke() will need (never secret material). */
  meta?: Record<string, string>;
};

export type ProviderCategory =
  | "ai"
  | "cloud"
  | "database"
  | "email"
  | "messaging"
  | "web3"
  | "observability"
  | "devtools"
  | "generated";

export type ProviderDefinition = {
  id: string;
  name: string;
  category: ProviderCategory;
  description: string;
  docsUrl: string;
  /** Brand colour for the UI tile. */
  color: string;
  /**
   * automatic: Keysquid creates and revokes keys itself.
   * assisted: the provider has no create-key API; Keysquid handles revocation,
   *           distribution and reminders but a human pastes the new key.
   */
  mode: "automatic" | "assisted";
  /** Built against partially verified API docs — shown as "Beta" in the UI. */
  beta?: boolean;
  connectFields: Field[];
  secretFields: Field[];
  outputs: { key: string; label: string; defaultEnv: string }[];
  /** Least-privilege setup instructions shown when connecting. */
  setup: string[];
  minIntervalMinutes?: number;
  /** For credentials that expire on their own (e.g. GitHub App tokens). */
  maxIntervalMinutes?: number;
  /** Assisted mode: label for the provider key ID a human pastes so the old key can be revoked. */
  assistedKeyIdLabel?: string;
  /** Warn the user when rotating this type has side effects. */
  caution?: string;
  validate(ctx: Omit<ProviderContext, "secretConfig" | "newKeyName">): Promise<{ account?: string }>;
  create(ctx: ProviderContext): Promise<CreatedCredential>;
  revoke(ctx: ProviderContext, version: { externalId: string; meta: Record<string, string>; /** Only for `usesCurrentValue` providers: the retiring version's values. */ values?: Record<string, string> }): Promise<void>;
  /** The credential rotates itself: create() gets the active values in ctx.current and revoke() gets the retiring version's values. */
  usesCurrentValue?: boolean;
  /**
   * Metadata revoke() needs for a pre-existing key the user asked us to retire
   * ("adopt"). Defaults to the new key's meta (same project/user/endpoint).
   */
  adoptMeta?(createdMeta: Record<string, string>): Record<string, string>;
  /** Optional: prove a freshly created credential actually works. */
  verify?(ctx: ProviderContext, values: Record<string, string>): Promise<void>;
  /**
   * Optional: every key that exists at the provider for this connection, so
   * forgotten or unmanaged keys can be found and revoked. Never returns
   * secret values (only IDs, names and redacted hints).
   */
  listKeys?(ctx: Omit<ProviderContext, "newKeyName" | "previous">): Promise<ProviderKey[]>;
  /** Build what revoke() needs for a key found by listKeys (defaults to its `meta`). */
  revokeMetaFor?(key: ProviderKey): Record<string, string>;
  /** Optional: limits the provider can enforce per key through its API. */
  limits?: ProviderLimits;
  /**
   * Optional: recent usage of one key (or its project), for the spend guard. Read with the connection's
   * admin credential inside the customer's agent; returns counts and dollars only, never key material.
   */
  usage?(ctx: Omit<ProviderContext, "newKeyName" | "previous">, key: { externalId: string; meta: Record<string, string> }, since: Date): Promise<UsageReport>;
  /** Limits that exist but can only be set in the provider's own dashboard. */
  manualLimits?: { title: string; body: string; url?: string; cta?: string }[];
};

export type ProviderKey = {
  externalId: string;
  name?: string;
  /** Redacted, e.g. "sk-…a1b2". Never the full value. */
  hint?: string;
  createdAt?: string;
  lastUsedAt?: string | null;
  status?: "active" | "disabled" | "expired";
  /** Extra context shown in the inventory, e.g. the project or user it belongs to. */
  scope?: string;
  /** What revoke() needs. */
  meta: Record<string, string>;
};

/**
 * Usage for the spend guard. Any of the three shapes, whatever the provider can report:
 * hourly request/token counts for the key, daily dollars for the key's project, or the key's lifetime spend.
 */
export type UsageReport = {
  /** Scope of the numbers: "key" (this key only) or "project" (shared with other keys in its project). */
  scope: "key" | "project";
  hourly?: { at: string; requests: number; tokens?: number; models?: string[] }[];
  daily?: { day: string; usd: number }[];
  cumulativeUsd?: number;
};

export type ProviderLimits = {
  /** One line on what the provider enforces. */
  summary: string;
  fields: (Field & { /** Can only be set when a key is created; takes effect from the next rotation. */ createOnly?: boolean; /** Applies to the whole project/endpoint, not just this key. */ shared?: boolean })[];
  /**
   * Apply `limits` to a key that already exists. Called on every new key
   * before it's used, and when the user changes limits on the current key.
   */
  apply(ctx: ProviderContext, key: { externalId: string; meta: Record<string, string> }, limits: Record<string, string>): Promise<void>;
};

export type DestinationContext = {
  credential: Record<string, string>;
  config: Record<string, string>;
  log: Logger;
};

/** `env`: the platform's own environment name when it has one (Railway "staging"), so onboarding needn't parse the label. */
export type TargetOption = { label: string; target: Record<string, string>; group?: string; env?: string };

export type DestinationDefinition = {
  id: string;
  name: string;
  beta?: boolean;
  /** Extra note shown when connecting (e.g. platform-specific behaviour). */
  note?: string;
  description: string;
  docsUrl: string;
  color: string;
  connectFields: Field[];
  targetFields: Field[];
  setup: string[];
  /** True when setting variables already triggers a deploy on the platform. */
  autoDeploysOnChange?: boolean;
  validate(ctx: DestinationContext): Promise<{ account?: string }>;
  discover?(ctx: DestinationContext): Promise<TargetOption[]>;
  /**
   * Upsert ONLY the given variables. Implementations must never remove or
   * overwrite variables they were not given.
   */
  setVariables(ctx: DestinationContext, target: Record<string, string>, vars: Record<string, string>, opts: { redeploy: boolean }): Promise<void>;
  redeploy?(ctx: DestinationContext, target: Record<string, string>): Promise<void>;
  /**
   * Optional: the variables already set on a target, for Smart setup's import.
   * `value` is null when the platform won't reveal it (write-only secrets).
   * `reference` marks a variable the platform fills in itself (Railway's
   * ${{Postgres.DATABASE_URL}}): imported as a name only, never counted or rotated.
   * Runs inside the agent only; values never leave it unsealed.
   */
  readVariables?(ctx: DestinationContext, target: Record<string, string>): Promise<{ key: string; value: string | null; reference?: boolean }[]>;
};

export class IntegrationError extends Error {
  constructor(
    message: string,
    public status?: number,
    public retryable = false,
  ) {
    super(message);
    this.name = "IntegrationError";
  }
}
