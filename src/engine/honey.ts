import { randomBytes } from "node:crypto";
import { ctx as vctx, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { awsQuery, xmlText } from "@/lib/dynamic/net";
import type { EngineDeps } from "./deps";
import type { JobRow } from "./store";
import { openDynamic } from "./dynamic";

/**
 * AWS honey tokens: a real IAM access key on a user with no permissions. Any
 * use of it anywhere (an attacker trying it) shows up in IAM's
 * GetAccessKeyLastUsed, which the agent polls. The admin connection is an
 * existing aws-iam dynamic secret (already sealed to the agent and approved).
 */

const IAM = { endpoint: "https://iam.amazonaws.com/", region: "us-east-1", service: "iam", version: "2010-05-08" };

async function adminOf(d: EngineDeps, workspaceId: string, dynamicSecretId: string) {
  const row = await d.store.getDynamicSecret(dynamicSecretId);
  if (!row || row.engine !== "aws-iam") throw new Error("Pick an AWS IAM dynamic secret as the admin connection.");
  const { sealed } = openDynamic(d, row, workspaceId);
  return { accessKeyId: sealed.config.accessKeyId!, secretAccessKey: sealed.credential.secretAccessKey!, sessionToken: sealed.credential.sessionToken || undefined };
}

const iam = (creds: Awaited<ReturnType<typeof adminOf>>, action: string, params: Record<string, string>, okCodes?: string[]) => awsQuery({ ...IAM, action, params, creds, okCodes });

export async function createAwsHoneyToken(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const t = await d.store.getHoneyToken(p.honeyTokenId!);
  if (!t || t.workspaceId !== job.workspaceId || t.kind !== "aws" || t.externalId) throw new Error("Honey token not found");
  const creds = await adminOf(d, job.workspaceId, t.config.dynamicSecretId!);
  const userName = `keysquid-honey-${randomBytes(5).toString("hex")}`;
  // Plausible-looking name, no policies, no groups: the key can do nothing at all.
  await iam(creds, "CreateUser", { UserName: userName, Path: "/" });
  // Explicit deny-all: overrides any resource policy that trusts the whole account or org.
  await iam(creds, "PutUserPolicy", { UserName: userName, PolicyName: "deny-all", PolicyDocument: JSON.stringify({ Version: "2012-10-17", Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }] }) });
  const k = await iam(creds, "CreateAccessKey", { UserName: userName });
  const accessKeyId = xmlText(k.xml, "AccessKeyId")!;
  const secretAccessKey = xmlText(k.xml, "SecretAccessKey")!;
  await d.store.updateHoneyToken(t.id, { externalId: accessKeyId, config: { ...t.config, userName }, status: "armed", lastCheckedAt: d.now() });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "honeytoken.created", targetType: "honey_token", targetId: t.id, meta: { accessKeyId } });
  const tab = publicKeyFromRaw(p.ephemeralPub!);
  return { accessKeyId, sealed: sealJson(tab, { values: { aws_access_key_id: accessKeyId, aws_secret_access_key: secretAccessKey } }, vctx.reveal(p.ephemeralPub!)) };
}

/** Poll every armed AWS honey token; any recorded use trips it. */
export async function checkHoneyTokens(d: EngineDeps, workspaceId: string) {
  let tripped = 0;
  for (const t of await d.store.armedHoneyTokens(50)) {
    if (t.workspaceId !== workspaceId || t.kind !== "aws" || !t.externalId) continue;
    try {
      const creds = await adminOf(d, workspaceId, t.config.dynamicSecretId!);
      const r = await iam(creds, "GetAccessKeyLastUsed", { AccessKeyId: t.externalId });
      const used = xmlText(r.xml, "LastUsedDate");
      if (used) {
        const event = { lastUsedDate: used, service: xmlText(r.xml, "ServiceName") ?? "", region: xmlText(r.xml, "Region") ?? "" };
        await d.store.updateHoneyToken(t.id, { status: "triggered", triggeredAt: d.now(), lastCheckedAt: d.now(), lastEvent: event });
        await d.store.audit({ workspaceId, actor: "worker", action: "honeytoken.triggered", targetType: "honey_token", targetId: t.id, meta: { name: t.name, ...event } });
        await d.alert(workspaceId, "Honey token used", `Someone used the decoy AWS key “${t.name}” (${t.externalId}) at ${used} against ${event.service || "AWS"} ${event.region}. It can't do anything, but whoever has it got it from where you planted it. Investigate that place now.`).catch(() => {});
        tripped++;
      } else {
        await d.store.updateHoneyToken(t.id, { lastCheckedAt: d.now() });
      }
    } catch (e) {
      await d.store.updateHoneyToken(t.id, { lastCheckedAt: d.now(), lastEvent: { error: (e as Error).message.slice(0, 200) } });
    }
  }
  return { tripped };
}
