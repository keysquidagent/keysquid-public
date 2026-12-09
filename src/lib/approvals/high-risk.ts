/**
 * High-risk jobs: the agent-local policy that decides whether the agent runs a
 * job that could move secret material out of it (to a browser tab key, a new
 * session, a freshly minted credential, an export) when Keysquid's servers ask.
 *
 * The policy comes ONLY from the agent's own environment, never from the
 * control plane:
 *
 *   KEYSQUID_HIGH_RISK=approve   (default when KEYSQUID_APPROVERS is set)
 *       every high-risk job needs a fresh passkey signature from a pinned owner
 *   KEYSQUID_HIGH_RISK=refuse    (default when no approver is pinned)
 *       high-risk jobs are refused; turn on approvals to use them
 *   KEYSQUID_HIGH_RISK=allow     (legacy, agent <= 0.3 behaviour)
 *       the agent trusts the control plane; logged and flagged in the dashboard
 *
 * A broken KEYSQUID_APPROVERS value never crashes the agent: if no valid
 * approver is left the mode is "refuse", whatever KEYSQUID_HIGH_RISK says.
 *
 * Pure: no Node or browser APIs.
 */

export type HighRiskMode = "approve" | "refuse" | "allow";

/** Jobs that can hand secret material (or a fresh credential) to whoever the control plane names. */
export const HIGH_RISK_JOBS = [
  "reveal_secrets", // values sealed to a browser tab key the server picks
  "kms_crypt", // KMS decrypt/encrypt from the dashboard
  "pam_session_start", // a privileged session to a target
  "pam_replay", // a session recording
  "dynamic_lease", // freshly minted database/cloud credentials
  "vault_session", // an Agent Vault session token
  "pki_issue", // a certificate from your CA
  "ssh_sign", // an SSH certificate from your CA
  "adopt_credential", // a stored value moved into a provider connection
  // Key tasks: who holds the workspace key. With approvers pinned they need a passkey; without,
  // the agent refuses them (only the first recovery kit and a holder-neutral rekey run), see agent/keyring.ts.
  "keyset_add_holder",
  "keyset_remove_holder",
  "keyset_rekey",
  "keyset_destroy_key",
] as const;

/** Job kinds for backups and exports: always high-risk. */
const EXPORT_PREFIXES = ["export_", "backup_"];

/**
 * Jobs whose output stays sealed to the agent itself, so they're allowed in
 * "refuse" mode (a fresh setup with no passkey yet must still work). With
 * approvals on they still need a passkey tap.
 */
const CONTAINED = new Set<string>(["adopt_credential"]);

export function isHighRisk(kind: string): boolean {
  return (HIGH_RISK_JOBS as readonly string[]).includes(kind) || EXPORT_PREFIXES.some((p) => kind.startsWith(p));
}

/** High-risk jobs that need a passkey approval with approvals on, beyond core.APPROVED_JOBS. */
export function highRiskNeedsApproval(kind: string): boolean {
  return isHighRisk(kind);
}

const LABEL: Record<string, string> = {
  reveal_secrets: "revealing secret values in the dashboard",
  kms_crypt: "KMS encrypt/decrypt from the dashboard",
  pam_session_start: "privileged-access sessions",
  pam_replay: "session recordings",
  dynamic_lease: "issuing dynamic credentials",
  vault_session: "Agent Vault sessions",
  pki_issue: "issuing certificates",
  ssh_sign: "signing SSH certificates",
  adopt_credential: "turning stored keys into connections",
  keyset_add_holder: "giving the workspace key to a new holder",
  keyset_remove_holder: "removing a holder of the workspace key",
  keyset_rekey: "creating a new workspace key",
  keyset_destroy_key: "destroying an old workspace key",
};

export function resolveHighRiskMode(o: { env: string | undefined; approvers: number; approverErrors: number }): { mode: HighRiskMode; warnings: string[] } {
  const raw = (o.env ?? "").trim().toLowerCase();
  const warnings: string[] = [];
  if (raw && !["approve", "refuse", "allow"].includes(raw)) warnings.push(`KEYSQUID_HIGH_RISK="${raw}" isn't approve, refuse or allow: using the safe default.`);
  if (o.approverErrors && !o.approvers) {
    warnings.push("KEYSQUID_APPROVERS is set but none of its entries is valid: the agent refuses high-risk jobs until you fix it (copy it again from Keysquid → Agent).");
    return { mode: "refuse", warnings };
  }
  if (raw === "refuse") return { mode: "refuse", warnings };
  if (o.approvers) {
    if (raw === "allow") warnings.push("KEYSQUID_HIGH_RISK=allow is ignored while approvers are pinned: high-risk jobs need your passkey.");
    return { mode: "approve", warnings };
  }
  if (raw === "approve") warnings.push("KEYSQUID_HIGH_RISK=approve but no approver is pinned: high-risk jobs are refused until you set KEYSQUID_APPROVERS.");
  if (raw === "allow") {
    warnings.push("KEYSQUID_HIGH_RISK=allow: the agent reveals, decrypts and issues credentials whenever Keysquid's servers ask. Turn on passkey approvals instead.");
    return { mode: "allow", warnings };
  }
  return { mode: "refuse", warnings };
}

/**
 * null = the job may run (the normal approval check still applies in
 * "approve" mode); otherwise why the agent refuses it.
 */
export function highRiskRefusal(mode: HighRiskMode, kind: string): string | null {
  if (!isHighRisk(kind)) return null;
  if (mode !== "refuse" || CONTAINED.has(kind)) return null;
  const what = LABEL[kind] ?? kind.replace(/_/g, " ");
  return `Your agent refuses ${what} until you turn on passkey approvals (Keysquid → Agent → Turn on approvals). This protects your secrets even if Keysquid's servers are compromised.`;
}

/** Reveals above this many values (or recursive ones) must be approved as a bulk reveal. */
export const REVEAL_BULK_DEFAULT = 50;

export function revealMaxFromEnv(v: string | undefined): number {
  const n = Number(v);
  return Number.isInteger(n) && n >= 1 && n <= 2000 ? n : REVEAL_BULK_DEFAULT;
}

/** With approvals on: a reveal of many values must have been signed as a bulk reveal. */
export function bulkRevealRefusal(o: { recursive: boolean; count: number; max: number; bulk: boolean }): string | null {
  if (o.bulk) return null;
  if (o.recursive) return "This reveals every folder below this one. Approve it as a bulk reveal.";
  if (o.count > o.max) return `This folder has ${o.count} values, more than the ${o.max} your agent reveals at once. Approve it as a bulk reveal.`;
  return null;
}
