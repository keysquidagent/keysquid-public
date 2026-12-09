import { JOB_APPROVAL_TTL_MS, subjects, type Approver } from "../src/lib/approvals/core";
import { covers, digestOf, sha256hex, verifyEnvelope } from "../src/lib/approvals/verify";
import type { ApprovalSubject, EngineDeps } from "../src/engine/deps";
import type { JobRow } from "../src/engine/store";
import type { AgentState } from "./state";

/**
 * The agent's approval checker. Trust comes only from KEYSQUID_APPROVERS (this
 * process's environment): a row is usable only if it carries a WebAuthn
 * signature, from one of those passkeys, over exactly its current contents,
 * for the workspace this agent was paired with.
 *
 * Two replay defences persist across restarts (in the agent's data dir):
 *  - one-off approvals (revokes, pasted keys) are single use;
 *  - per row, the newest approval time seen is remembered, and an older
 *    signature for that row is refused. Restoring an earlier signed version
 *    of a row (a leaked credential you replaced, a looser limit) fails once
 *    the agent has seen the newer one.
 */
export function makeApprovals(o: {
  approvers: Approver[];
  origin: string;
  /** The workspace this agent was paired with. Anything else is refused. */
  workspaceId: string;
  state: AgentState;
  now?: () => number;
  log?: (msg: string, extra?: Record<string, unknown>) => void;
}): NonNullable<EngineDeps["approvals"]> {
  const now = o.now ?? Date.now;
  const verified = new Map<string, ReturnType<typeof verifyEnvelope> | string>();
  const announced = new Set<string>();

  const verify = (env: unknown, workspaceId: string) => {
    if (workspaceId !== o.workspaceId) return "belongs to a different workspace than this agent";
    const key = sha256hex(JSON.stringify(env ?? null));
    let v = verified.get(key);
    if (v === undefined) {
      try {
        v = verifyEnvelope(env, { approvers: o.approvers, origin: o.origin, workspaceId: o.workspaceId });
      } catch (e) {
        v = (e as Error).message;
      }
      if (verified.size > 5000) verified.clear();
      verified.set(key, v);
    }
    return v;
  };

  function digestFor(s: ApprovalSubject): { workspaceId: string; digest: string } {
    switch (s.kind) {
      case "integration":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.integration(s.row)) };
      case "destination":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.destination(s.row)) };
      case "secret":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.secret(s.row)) };
      case "binding":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.binding(s.row)) };
      case "kvsecret":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.kvsecret(s.row)) };
      case "identity":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.identity(s.row, s.grants)) };
      case "sync":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.sync(s.row)) };
      case "import":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.import(s.row)) };
      case "dynamic":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.dynamic(s.row)) };
      case "ca":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.ca(s.row)) };
      case "certtemplate":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.certtemplate(s.row)) };
      case "kmskey":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.kmskey(s.row)) };
      case "vaultservice":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.vaultservice(s.row)) };
      case "vaultbundle":
        return { workspaceId: s.row.workspaceId, digest: digestOf(subjects.vaultbundle(s.row)) };
      case "pamresource":
        return { workspaceId: s.workspaceId, digest: digestOf(subjects.pamresource(s.row)) };
    }
  }

  return {
    check(s) {
      const r = s.row;
      let workspaceId: string;
      let digest: string;
      try {
        ({ workspaceId, digest } = digestFor(s));
      } catch (e) {
        return `malformed: ${(e as Error).message}`;
      }
      if (!r.approval) return "not approved yet";
      const a = verify(r.approval, workspaceId);
      if (typeof a === "string") return a;
      if (!covers(a, s.kind, r.id, digest)) return "changed since it was approved";
      const rowKey = `${s.kind}:${r.id}`;
      const newest = o.state.highWater(rowKey);
      if (newest !== undefined && a.iat < newest) return "an older approval than one this agent already saw for it (rollback attempt?)";
      if (newest === undefined || a.iat > newest) o.state.setHighWater(rowKey, a.iat);
      const tag = `${rowKey}:${digest}`;
      if (!announced.has(tag)) {
        if (announced.size > 5000) announced.clear();
        announced.add(tag);
        o.log?.("using approved item", { kind: s.kind, id: r.id, digest: digest.slice(0, 16), approvedAt: new Date(a.iat).toISOString() });
      }
      return null;
    },
    invalidate(kind: string, id: string) {
      const k = `${kind}:${id}`;
      const t = now();
      if ((o.state.highWater(k) ?? 0) < t) o.state.setHighWater(k, t);
    },
    remember(key: string) {
      if (o.state.highWater(`mem:${key}`) === undefined) o.state.setHighWater(`mem:${key}`, now());
    },
    remembered(prefix: string) {
      return o.state.keysWith(`mem:${prefix}`).map((k) => k.slice(4 + prefix.length));
    },
    checkJob(job: JobRow) {
      const payload = job.payload as Record<string, unknown>;
      const env = payload.approval;
      if (!env) return "no approval attached";
      const a = verify(env, job.workspaceId);
      if (typeof a === "string") return a;
      const t = now();
      if (a.iat > t + 60_000 || t - a.iat > JOB_APPROVAL_TTL_MS) return "approval expired, approve again";
      const item = a.items.find((i) => i.k === `job:${job.kind}`);
      let digest: string;
      try {
        digest = digestOf(subjects.job(job.kind, job.workspaceId, payload));
      } catch (e) {
        return `malformed: ${(e as Error).message}`;
      }
      if (!item || item.d !== digest) return "approval is for a different action";
      // One approval, one action, even across restarts.
      if (!o.state.useOnce(`job:${item.id}`, t, JOB_APPROVAL_TTL_MS * 2)) return "this approval was already used";
      return null;
    },
  };
}
