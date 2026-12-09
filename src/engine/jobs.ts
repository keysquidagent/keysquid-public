import { redact } from "@/integrations/http";
import { createAwsHoneyToken } from "./honey";
import { dynamicJob } from "./dynamic";
import { crlJob, importCa, issueJob, setupCa, sshSignJob } from "./pki";
import { kmsCryptJob, kmsVersionJob } from "./kms";
import type { EngineDeps } from "./deps";
import type { JobRow } from "./store";
import { ApprovalError, destinationCtx, openIntegration, purgeSecret, rotateSecret, unreadable } from "./rotate";
import { jobNeedsApproval } from "@/lib/approvals/core";
import { sha256hex } from "@/lib/approvals/verify";
import { revealSecrets, syncSecrets } from "./secrets";
import { pamJob } from "./pam";
import { adoptCredential, scanPlatform } from "./onboarding";
import { applyLimitsNow, listProviderKeys, revokeActive, revokeExternal, revokeVersionNow, usageReport } from "./manage";

/** Claim one queued job atomically, within this store's scope (safe with many workers). */
export async function claimJob(d: EngineDeps): Promise<JobRow | null> {
  return d.store.claimJob();
}

export async function runJob(d: EngineDeps, job: JobRow): Promise<void> {
  const redactList: string[] = [];
  try {
    const result = await dispatch(d, job, redactList);
    await d.store.finishJob(job.id, { status: "done", result: result ?? null, finishedAt: d.now() });
  } catch (e) {
    await d.store.finishJob(job.id, { status: "error", error: redact((e as Error).message ?? String(e), redactList).slice(0, 1000), finishedAt: d.now() });
  }
}

async function dispatch(d: EngineDeps, job: JobRow, redactList: string[]): Promise<unknown> {
  const p = job.payload as Record<string, string>;
  // Agent-local high-risk policy first: e.g. no reveals at all until approvals are on.
  const blocked = d.jobPolicy?.check(job);
  if (blocked) throw new ApprovalError(blocked);
  if (d.approvals && jobNeedsApproval(job.kind, job.payload)) {
    const refused = d.approvals.checkJob(job);
    if (refused) throw new ApprovalError(`Refused by your agent: this action needs a fresh passkey approval (${refused}).`);
  }
  switch (job.kind) {
    case "validate_integration": {
      const integ = await d.store.getIntegration(p.integrationId!);
      if (!integ || integ.workspaceId !== job.workspaceId) throw new Error("Integration not found");
      const provider = d.provider(integ.provider);
      if (!provider) throw new Error("Unknown provider");
      try {
        let opened: ReturnType<typeof openIntegration>;
        try {
          opened = openIntegration(d, integ);
        } catch (e) {
          throw e instanceof ApprovalError ? e : new Error(unreadable(e, provider.name));
        }
        redactList.push(...Object.values(opened.credential));
        const r = await provider.validate({ credential: opened.credential, config: opened.config, log: () => {} });
        await d.store.setIntegrationStatus(integ.id, { status: "ok", lastError: null, lastValidatedAt: d.now() });
        return r;
      } catch (e) {
        await d.store.setIntegrationStatus(integ.id, { status: "error", lastError: redact((e as Error).message, redactList).slice(0, 500), lastValidatedAt: d.now() });
        throw e;
      }
    }
    case "validate_destination":
    case "discover_targets": {
      const dest = await d.store.getDestination(p.destinationId!);
      if (!dest || dest.workspaceId !== job.workspaceId) throw new Error("Destination not found");
      const def = d.destination(dest.platform);
      if (!def) throw new Error("Unknown platform");
      try {
        let dctx;
        try {
          dctx = destinationCtx(d, dest, () => {});
        } catch (e) {
          throw e instanceof ApprovalError ? e : new Error(unreadable(e, def.name));
        }
        redactList.push(...Object.values(dctx.credential));
        // The agent's allowlist also covers connections: a changed host must not get the credential.
        const refused = d.allowConnection?.(dest.platform, dctx.config);
        if (refused) throw new Error(refused);
        if (job.kind === "discover_targets") {
          if (!def.discover) return { options: [] };
          return { options: (await def.discover(dctx)).slice(0, 500) };
        }
        const r = await def.validate(dctx);
        await d.store.setDestinationStatus(dest.id, { status: "ok", lastError: null, lastValidatedAt: d.now() });
        return r;
      } catch (e) {
        if (job.kind === "validate_destination") await d.store.setDestinationStatus(dest.id, { status: "error", lastError: redact((e as Error).message, redactList).slice(0, 500), lastValidatedAt: d.now() });
        throw e;
      }
    }
    case "rotate_now": {
      const s = await d.store.getSecret(p.secretId!);
      if (!s || s.workspaceId !== job.workspaceId || s.deletedAt) throw new Error("Secret not found");
      if (d.approvals && p.versionId) {
        // The owner approved one specific pasted ciphertext; refuse any other.
        const v = await d.store.getVersion(s.id, p.versionId);
        if (!v?.valueSealed || sha256hex(v.valueSealed) !== p.valueDigest) throw new ApprovalError("The pasted key doesn't match the one you approved.");
      }
      return rotateSecret(d, s.id, p.emergency === "true" ? "emergency" : "manual", { suppliedVersionId: p.versionId || undefined });
    }
    case "emergency_rotate_all": {
      const list = await d.store.listEnabledSecrets(job.workspaceId);
      const results: Record<string, string> = {};
      // Sequential on purpose: avoids hammering a platform with parallel redeploys.
      for (const id of list) results[id] = (await rotateSecret(d, id, "emergency")).status;
      await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "workspace.emergency_rotation_finished", meta: { count: list.length } });
      return results;
    }
    case "revoke_version": {
      await own(d, job, p.secretId!);
      return revokeVersionNow(d, p.secretId!, p.versionId!, d.approvals ? p.externalId ?? "" : p.externalId);
    }
    case "revoke_active": {
      await own(d, job, p.secretId!);
      return revokeActive(d, p.secretId!, d.approvals ? p.externalId ?? "" : p.externalId);
    }
    case "apply_limits": {
      await own(d, job, p.secretId!);
      return applyLimitsNow(d, p.secretId!);
    }
    case "list_keys": {
      const i = await d.store.getIntegration(p.integrationId!);
      if (!i || i.workspaceId !== job.workspaceId) throw new Error("Provider connection not found");
      return listProviderKeys(d, i.id);
    }
    case "revoke_external": {
      const i = await d.store.getIntegration(p.integrationId!);
      if (!i || i.workspaceId !== job.workspaceId) throw new Error("Provider connection not found");
      return revokeExternal(d, i.id, p.externalId!);
    }
    case "send_alert":
      await d.alert(job.workspaceId, String(p.title ?? "Keysquid"), String(p.body ?? ""));
      return { sent: true };
    case "reveal_secrets":
      return revealSecrets(d, job);
    case "sync_secrets":
      return syncSecrets(d, job);
    case "honey_create":
      return createAwsHoneyToken(d, job);
    case "dynamic_lease":
    case "dynamic_revoke":
      return dynamicJob(d, job);
    case "pki_create_ca":
      return setupCa(d, job);
    case "pki_import_ca":
      return importCa(d, job);
    case "pki_issue":
      return issueJob(d, job);
    case "pki_crl":
      return crlJob(d, job);
    case "ssh_sign":
      return sshSignJob(d, job);
    case "kms_create_key":
    case "kms_rotate_key":
      return kmsVersionJob(d, job);
    case "kms_crypt":
      return kmsCryptJob(d, job);
    // ── PAM ──
    case "pam_session_start":
    case "pam_session_end":
    case "pam_replay":
    case "pam_rotate":
      return pamJob(d, job);
    // ── Agent Vault ──
    case "vault_session":
      if (!d.vault) throw new Error("Agent Vault runs in your agent. Update and restart it, and set KEYSQUID_VAULT_PORT.");
      return d.vault.mintForJob(job);
    // ── Smart setup ──
    case "scan_platform":
      return scanPlatform(d, job, redactList);
    case "adopt_credential":
      return adoptCredential(d, job, redactList);
    case "usage_check": {
      await own(d, job, p.secretId!);
      return usageReport(d, p.secretId!);
    }
    case "purge_secret":
    case "purge_integration":
      return purgeDeleted(d);
    default:
      throw new Error(`Unknown job kind ${job.kind satisfies never}`);
  }
}

async function own(d: EngineDeps, job: JobRow, secretId: string) {
  const s = await d.store.getSecret(secretId);
  if (!s || s.workspaceId !== job.workspaceId || s.deletedAt) throw new Error("Key not found");
}

/**
 * Finish soft deletes: revoke outstanding keys of deleted secrets, then drop
 * the rows; drop deleted integrations once none of their secrets remain.
 * Also runs from housekeeping, so failures are retried. Scoped by the store.
 */
export async function purgeDeleted(d: EngineDeps) {
  let purged = 0;
  for (const id of await d.store.softDeletedSecrets(100)) if ((await purgeSecret(d, id)).remaining === 0) purged++;
  for (const id of await d.store.deadIntegrations()) {
    if (!(await d.store.integrationHasSecrets(id))) await d.store.deleteIntegration(id);
  }
  return { purged };
}
