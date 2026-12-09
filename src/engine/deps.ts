import type { VaultPrivateKey, VaultPublicKey } from "@/lib/crypto/vault";
import type { DestinationDefinition, ProviderDefinition } from "@/integrations/types";
import type { VersionAuth } from "./version-auth";
import type { PamDeps, PamResourceRow } from "./pam-types";
import type { VaultBundleRow, VaultServiceRow } from "./vault-types";
import type { BindingRow, CaRow, CertTemplateRow, DestinationRow, DynamicRow, KmsKeyRow, EngineStore, GrantRow, IdentityRow, ImportRow, IntegrationRow, JobRow, KvSecretRow, SecretRow, SyncRow } from "./store";

export type ApprovalSubject =
  | { kind: "integration"; row: IntegrationRow }
  | { kind: "destination"; row: DestinationRow }
  | { kind: "secret"; row: SecretRow }
  | { kind: "binding"; row: BindingRow; workspaceId: string }
  | { kind: "kvsecret"; row: KvSecretRow; workspaceId: string }
  | { kind: "identity"; row: IdentityRow; grants: GrantRow[] }
  | { kind: "sync"; row: SyncRow; workspaceId: string }
  | { kind: "import"; row: ImportRow; workspaceId: string }
  | { kind: "dynamic"; row: DynamicRow; workspaceId: string }
  | { kind: "ca"; row: CaRow }
  | { kind: "certtemplate"; row: CertTemplateRow; workspaceId: string }
  | { kind: "kmskey"; row: KmsKeyRow }
  // PAM
  | { kind: "pamresource"; row: PamResourceRow; workspaceId: string }
  // Agent Vault
  | { kind: "vaultservice"; row: VaultServiceRow }
  | { kind: "vaultbundle"; row: VaultBundleRow };

export type EngineDeps = {
  /** All state goes through the store: Postgres for the hosted worker, the agent API inside an agent. */
  store: EngineStore;
  /** Key new versions are sealed to (hosted vault key, or the agent's own key). */
  pub: VaultPublicKey;
  /** Keys this process can open ciphertext with. */
  keys: VaultPrivateKey[];
  provider(id: string): ProviderDefinition | undefined;
  destination(id: string): DestinationDefinition | undefined;
  alert(workspaceId: string, title: string, body: string): Promise<void>;
  now(): Date;
  /** Pause between creating a key and using it (provider propagation). */
  sleep(ms: number): Promise<void>;
  /**
   * Optional guard run before any value is written to a platform. A
   * customer-hosted agent uses it to refuse destinations its owner hasn't
   * allowed, even if the control plane asks.
   */
  allowDestination?(platform: string, target: Record<string, string>, config: Record<string, string>): string | null;
  /**
   * Optional guard run before a platform credential is used at all (validate,
   * discover): checks only the connection settings (host, account), since no
   * key is being written.
   */
  allowConnection?(platform: string, config: Record<string, string>): string | null;
  /**
   * Refuse credentials whose non-secret settings (hosts, accounts) weren't
   * sealed together with them. The agent sets this: settings stored in
   * Keysquid's database could otherwise be changed to redirect a credential.
   */
  requireBoundConfig?: boolean;
  /**
   * Owner approvals (customer-hosted agent with KEYSQUID_APPROVERS set): returns
   * null when the row or job carries a valid passkey signature from a pinned
   * approver, otherwise why not. The engine refuses to use anything refused.
   */
  approvals?: {
    check(s: ApprovalSubject): string | null;
    checkJob(job: JobRow): string | null;
    /** Refuse every approval of this row made before now (e.g. after the agent saw it disabled). */
    invalidate?(kind: string, id: string): void;
    /** Monotonic memory in the agent's own state file (e.g. revoked certificate serials). */
    remember?(key: string): void;
    remembered?(prefix: string): string[];
  };
  /** The agent's own tags on key versions (see version-auth.ts). */
  versionAuth?: VersionAuth;
  /** Agent Vault (customer-hosted agent only; see agent/vault.ts): mints session tokens for dashboard-created sessions. */
  vault?: { mintForJob(job: JobRow): Promise<unknown> };
  /** Privileged access (customer-hosted agent only; see pam.ts). */
  pam?: PamDeps;
  /**
   * Agent-local policy for high-risk jobs (see lib/approvals/high-risk.ts).
   * check() returns why a job is refused before anything else runs, or null.
   */
  jobPolicy?: { check(job: JobRow): string | null; revealMax: number };
  /**
   * Trust-on-first-use memory in the agent's own state file: the highest
   * legacy (un-MAC'd) KMS version accepted per key, destinations learned
   * during the allowlist learning window.
   */
  trust?: { get(key: string): number | undefined; set(key: string, value: number): void };
};
