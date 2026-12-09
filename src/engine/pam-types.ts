import type { ApprovalEnvelope } from "@/lib/approvals/core";

/**
 * Privileged access (PAM) types shared by the engine, the agent API and the
 * agent's session listeners. Nothing here carries plaintext credentials.
 */

export type PamKind = "ssh" | "postgres" | "mysql";
export const PAM_KINDS: readonly PamKind[] = ["ssh", "postgres", "mysql"];

/** A row of pam_resources (src/lib/db/schema.ts; pam-store-db.ts checks the two stay identical). */
export type PamResourceRow = {
  id: string; projectId: string; kind: PamKind; name: string; host: string; port: number; username: string;
  config: Record<string, string>; policy: Record<string, string>; connectionSealed: string;
  rotatedSealed: string | null; rotatedTag: string | null; lastRotatedAt: Date | null; rotationError: string | null;
  approval: ApprovalEnvelope | null; createdAt: Date;
};
/** A row of pam_sessions. */
export type PamSessionRow = {
  id: string; workspaceId: string; resourceId: string; userId: string | null; userEmail: string; reason: string | null;
  status: "active" | "ended" | "failed"; endReason: string | null; expiresAt: Date; connectedAt: Date | null; endedAt: Date | null;
  clientAddr: string | null; bytes: number; commandCount: number; blockedCount: number; recordingChunks: number; createdAt: Date;
};

/** What the browser seals to the agent for a resource (context pam:<id>). */
export type PamSealed = {
  kind: PamKind;
  projectId: string;
  name: string;
  host: string;
  port: number;
  username: string;
  config: Record<string, string>;
  policy: Record<string, string>;
  credential: { password?: string; privateKey?: string; passphrase?: string };
};

export type PamSessionInsert = { id: string; resourceId: string; userId: string | null; userEmail: string; reason: string | null; expiresAt: Date };
export type PamSessionPatch = Partial<Pick<PamSessionRow, "status" | "endReason" | "connectedAt" | "endedAt" | "clientAddr" | "bytes" | "commandCount" | "blockedCount" | "recordingChunks">>;
export type PamRotationPatch = { rotatedSealed: string; rotatedTag: string; lastRotatedAt: Date; rotationError: null } | { rotationError: string };

/** State the PAM engine reads and writes (agent API → Postgres, scoped to one workspace). */
export interface PamStore {
  getResource(id: string): Promise<PamResourceRow | null>;
  setResourceRotation(id: string, patch: PamRotationPatch): Promise<void>;
  insertSession(s: PamSessionInsert): Promise<void>;
  getSession(id: string): Promise<PamSessionRow | null>;
  updateSession(id: string, patch: PamSessionPatch): Promise<void>;
  /** Append one recording chunk (ciphertext sealed by the agent to itself). */
  appendRecording(sessionId: string, seq: number, sealed: string, bytes: number): Promise<void>;
  getRecording(sessionId: string): Promise<{ seq: number; sealed: string }[]>;
  /** Delete recordings of sessions that started before `before`. Returns how many chunks went. */
  purgeRecordings(before: Date): Promise<number>;
}

/** The agent's live side: one-time credentials and the listeners that accept them. */
export interface PamRuntime {
  /** Remember a session the engine just minted (only a hash of the secret is kept). */
  register(s: { id: string; resourceId: string; kind: PamKind; secret: string; expiresAt: Date; userEmail: string }): void;
  /** Kill every connection of a session and refuse its credential from now on. */
  end(sessionId: string, reason: string): Promise<boolean>;
  /** Where users connect for this kind (null when that listener is off). */
  connectInfo(kind: PamKind): { host: string; port: number } | null;
  /** HMAC with a key derived from the agent's private key (for values the agent writes back). */
  tag(data: string): string;
  tagOk(data: string, tag: string | null | undefined): boolean;
  /** SSH host keys the agent learned on first use (resources that allow TOFU). */
  hostKeys?: HostKeyMemory;
}

export type HostKeyMemory = { get(resourceId: string): string | undefined; set(resourceId: string, fp: string): void };

export type PamDeps = { store: PamStore; runtime?: PamRuntime };

export const PAM_MAX_SESSION_SECONDS = 8 * 3600;
export const PAM_MIN_SESSION_SECONDS = 60;

export const pamCtx = {
  /** A resource's connection + policy, sealed in the browser to the agent. */
  resource: (id: string) => `pam:${id}`,
  /** A rotated credential, sealed by the agent to itself. */
  rotated: (id: string) => `pam-rot:${id}`,
  /** One recording chunk, sealed by the agent to itself. */
  recording: (sessionId: string, seq: number) => `pam-rec:${sessionId}:${seq}`,
};
