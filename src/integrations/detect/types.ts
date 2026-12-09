/**
 * Recognising keys in an app's environment ("Smart setup").
 *
 * Browser-safe: no server imports. The same rules run in the browser (a pasted
 * .env never leaves the device in readable form) and in the agent (variables
 * read from a hosting platform). Results carry names and labels only.
 */

export type DetectRule = {
  /** Unique rule id, e.g. "openai". */
  id: string;
  /** Registry provider that can rotate this key, or null for a service Keysquid recognises but can't rotate yet. */
  providerId: string | null;
  service: { name: string; color: string; /** BrandIcon id (defaults to providerId). */ icon?: string };
  /**
   * Value patterns. Capture group 1 is the credential. The first one is also
   * used by `keysquid scan` (see lib/scan/rules.ts), so keep it unanchored with
   * \b boundaries; a value only counts as a match when group 1 is the whole value.
   */
  values?: RegExp[];
  /** Variable-name patterns (used when the value is unknown or ambiguous). */
  names?: RegExp[];
  /** Which provider output a variable feeds, by name (default: the provider's first output). */
  outputs?: { name: RegExp; output: string }[];
  /** Non-secret settings that belong to this service (account IDs, regions, hosts). */
  companions?: { name: RegExp; field: string }[];
  /**
   * The detected key can itself mint keys, so it can be the connection
   * credential. Inside the agent (never in the browser), each stored variable
   * matching `name` fills these SECRET connect fields; `config` fills
   * non-secret connection settings, sealed with the credential. `services`
   * limits it to some hosts (e.g. only Neon's owner role can create roles).
   */
  selfConnect?: { map: { name: RegExp; fields: string[] }[]; config?: { name: RegExp; field: string }[]; services?: string[]; note: string };
  /**
   * Connect fields the agent can fill from stored variables while the user
   * pastes the rest (e.g. Cloudflare: the app's own token, to copy its
   * permissions). Filled inside the agent, never in the browser: secret fields
   * go into the credential, others into its sealed settings.
   */
  prefill?: { name: RegExp; field: string }[];
  /** Host-based branding of a match (e.g. Postgres on *.neon.tech is "Neon"). */
  hosts?: { re: RegExp; service: { name: string; color: string; icon: string } }[];
  /** Never show a hint (connection strings, JSON, PEM). */
  noHint?: boolean;
  /** Creating the connection credential needs real know-how: off by default in setup. */
  advanced?: boolean;
  /** Where to create the connection credential: one deep link, one paste field. */
  connect: { url: string; label: string; field: string; scopes?: string };
  /** Reserved for a later OAuth flow (not used in this build). */
  oauth?: string;
  /** For name-only matches with a value: minimum length and Shannon entropy to count as a key. */
  minLength?: number;
  entropy?: number;
  /** Include the first value pattern in `keysquid scan` under this id and name. */
  scan?: { id: string; name: string };
};

export type DetectKind = "key" | "setting" | "unknown";

export type Detection = {
  var: string;
  kind: DetectKind;
  ruleId: string | null;
  providerId: string | null;
  service: { name: string; color: string; icon: string } | null;
  confidence: "value" | "name" | "none";
  /** "…" plus the last 4 characters, for known key formats only. Never more. */
  hint: string | null;
  /** Provider output this variable feeds (keys only). */
  output: string | null;
  /** True for a non-secret setting that belongs to a recognised service (e.g. TWILIO_ACCOUNT_SID). */
  companion: boolean;
};
