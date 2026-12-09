/**
 * AWS engines. Requests are signed with our own SigV4 (net.ts) over fetch:
 * @aws-sdk/client-elasticache / client-memorydb aren't installed, and using
 * one transport for IAM/STS too keeps timeouts, redaction and test fakes
 * uniform.
 */
import { dynamicDeps } from "../deps";
import { awsJson, awsQuery, awsRegion, xmlAll, xmlText, type AwsCreds } from "../net";
import type { DynamicEngine, DynamicField, Lease, LeaseCtx } from "../types";
import { DynamicError, addSeconds, assertGenerated, assertTtl, field, generatePassword, generateUsername, isoUtc, list, log, parseJson, req, shortLeaseId } from "../util";

type Ctx = Pick<LeaseCtx, "config" | "credential">;

const credFields: DynamicField[] = [
  { key: "accessKeyId", label: "Access key ID", required: true, placeholder: "AKIA…" },
  { key: "secretAccessKey", label: "Secret access key", type: "password", secret: true, required: true },
  { key: "sessionToken", label: "Session token", type: "password", secret: true, help: "Only for temporary admin credentials." },
];

function creds(ctx: Ctx): AwsCreds {
  return {
    accessKeyId: req(ctx.config, "accessKeyId", "Access key ID"),
    secretAccessKey: req(ctx.credential, "secretAccessKey", "Secret access key"),
    sessionToken: ctx.credential.sessionToken?.trim() || undefined,
  };
}

type Partition = "aws" | "aws-us-gov" | "aws-cn";
const IAM_ENDPOINTS: Record<Partition, { endpoint: string; region: string; suffix: string }> = {
  aws: { endpoint: "https://iam.amazonaws.com/", region: "us-east-1", suffix: "amazonaws.com" },
  "aws-us-gov": { endpoint: "https://iam.us-gov.amazonaws.com/", region: "us-gov-west-1", suffix: "amazonaws.com" },
  "aws-cn": { endpoint: "https://iam.cn-north-1.amazonaws.com.cn/", region: "cn-north-1", suffix: "amazonaws.com.cn" },
};
const partitionOf = (region: string): Partition => (region.startsWith("cn-") ? "aws-cn" : region.startsWith("us-gov-") ? "aws-us-gov" : "aws");
const host = (svc: string, region: string) => `https://${svc}.${awsRegion(region)}.${IAM_ENDPOINTS[partitionOf(region)].suffix}/`;

/** Retry while AWS reports a resource is still settling (ElastiCache/MemoryDB modify operations are async). */
async function settle<T>(fn: () => Promise<T>, busyCodes: string[], ctx: Pick<LeaseCtx, "log">, attempts = 20): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await fn();
    } catch (e) {
      const code = (e as DynamicError).code ?? "";
      if (!busyCodes.includes(code) || i >= attempts) throw e;
      if (i === 1) log(ctx, `AWS reports ${code}; waiting for it to settle…`);
      await dynamicDeps.sleep(3000);
    }
  }
}

// ── AWS IAM: IAM users with access keys, or STS AssumeRole sessions ──────

const iamFields: DynamicField[] = [
  {
    key: "mode",
    label: "Credential type",
    type: "select",
    default: "iam-user",
    options: [
      { value: "iam-user", label: "IAM user + access key (revocable at any time)" },
      { value: "assume-role", label: "STS AssumeRole session (expires on its own, min 15 min)" },
    ],
  },
  ...credFields,
  { key: "region", label: "Region", default: "us-east-1", help: "Used for STS and returned with the credentials. The partition (aws, aws-cn, aws-us-gov) follows from it." },
  { key: "path", label: "IAM user path", default: "/keywheel/", help: "IAM user mode." },
  { key: "policyArns", label: "Managed policy ARNs", type: "textarea", help: "Comma or newline separated. IAM user mode: attached to the user. Assume-role mode: session policies." },
  { key: "policyDocument", label: "Inline policy (JSON)", type: "textarea", help: "IAM user mode: inline user policy. Assume-role mode: session policy that narrows the role." },
  { key: "groups", label: "IAM groups", help: "IAM user mode. Comma separated." },
  { key: "permissionsBoundary", label: "Permissions boundary ARN", help: "IAM user mode. Strongly recommended." },
  { key: "roleArn", label: "Role ARN", placeholder: "arn:aws:iam::123456789012:role/app-readonly", help: "Assume-role mode." },
  { key: "externalId", label: "External ID", help: "Assume-role mode, if the role's trust policy requires one." },
];

const ARN = /^arn:aws(-cn|-us-gov)?:iam::(\d{12}|aws):[A-Za-z0-9_+=,.@\-/]+$/;

function iamEndpoint(ctx: Ctx) {
  const region = awsRegion(field(iamFields, ctx.config, "region"));
  return { ...IAM_ENDPOINTS[partitionOf(region)], userRegion: region };
}

async function iam(ctx: Ctx, action: string, params: Record<string, string>, okCodes?: string[]) {
  const e = iamEndpoint(ctx);
  return awsQuery({ endpoint: e.endpoint, region: e.region, service: "iam", action, version: "2010-05-08", params, creds: creds(ctx), okCodes });
}
async function sts(ctx: Ctx, action: string, params: Record<string, string>) {
  const region = awsRegion(field(iamFields, ctx.config, "region"));
  return awsQuery({ endpoint: host("sts", region), region, service: "sts", action, version: "2011-06-15", params, creds: creds(ctx) });
}

async function deleteIamUser(ctx: Ctx & Pick<LeaseCtx, "log">, userName: string) {
  const NS = ["NoSuchEntity"];
  const keys = await iam(ctx, "ListAccessKeys", { UserName: userName }, NS);
  if (keys.code === "NoSuchEntity") return log(ctx, `IAM user ${userName} is already gone.`);
  for (const k of xmlAll(keys.xml, "AccessKeyId")) await iam(ctx, "DeleteAccessKey", { UserName: userName, AccessKeyId: k }, NS);
  const attached = await iam(ctx, "ListAttachedUserPolicies", { UserName: userName, MaxItems: "100" }, NS);
  for (const arn of xmlAll(attached.xml, "PolicyArn")) await iam(ctx, "DetachUserPolicy", { UserName: userName, PolicyArn: arn }, NS);
  const inline = await iam(ctx, "ListUserPolicies", { UserName: userName, MaxItems: "100" }, NS);
  for (const name of xmlAll(xmlText(inline.xml, "PolicyNames") ?? "", "member")) await iam(ctx, "DeleteUserPolicy", { UserName: userName, PolicyName: name }, NS);
  const groups = await iam(ctx, "ListGroupsForUser", { UserName: userName, MaxItems: "100" }, NS);
  for (const g of xmlAll(groups.xml, "GroupName")) await iam(ctx, "RemoveUserFromGroup", { UserName: userName, GroupName: g }, NS);
  await iam(ctx, "DeleteLoginProfile", { UserName: userName }, NS);
  await iam(ctx, "DeleteUser", { UserName: userName }, NS);
  log(ctx, `Deleted IAM user ${userName}.`);
}

export const awsIamDynamic: DynamicEngine = {
  id: "aws-iam",
  name: "AWS IAM",
  category: "cloud",
  description: "Short-lived AWS credentials: a temporary IAM user with an access key (deleted at expiry), or an STS AssumeRole session.",
  docsUrl: "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp.html",
  color: "#FF9900",
  configFields: iamFields,
  outputs: [
    { key: "accessKeyId", label: "Access key ID" },
    { key: "secretAccessKey", label: "Secret access key" },
    { key: "sessionToken", label: "Session token (assume-role only)" },
    { key: "region", label: "Region" },
  ],
  setup: [
    "IAM user mode: give the Keysquid admin principal iam:CreateUser, iam:DeleteUser, iam:TagUser, iam:GetUser, iam:CreateAccessKey, iam:DeleteAccessKey, iam:ListAccessKeys, iam:AttachUserPolicy, iam:DetachUserPolicy, iam:ListAttachedUserPolicies, iam:PutUserPolicy, iam:DeleteUserPolicy, iam:ListUserPolicies, iam:AddUserToGroup, iam:RemoveUserFromGroup, iam:ListGroupsForUser, iam:DeleteLoginProfile on arn:aws:iam::<account>:user/keywheel/*.",
    "Also require a permissions boundary (iam:PermissionsBoundary condition on iam:CreateUser) so Keysquid can never mint more access than the boundary allows.",
    "Assume-role mode: allow sts:AssumeRole on the target role, and trust the Keysquid principal in that role's trust policy (with an external ID).",
    "New IAM access keys can take a few seconds to work everywhere (IAM is eventually consistent).",
  ],
  async validate(ctx) {
    const mode = field(iamFields, ctx.config, "mode");
    if (mode === "assume-role" && !ARN.test(req(ctx.config, "roleArn", "Role ARN"))) throw new DynamicError("Role ARN looks wrong.");
    if (ctx.config.policyDocument?.trim()) parseJson(ctx.config.policyDocument, "Inline policy");
    for (const a of list(ctx.config.policyArns)) if (!ARN.test(a)) throw new DynamicError(`Not a policy ARN: ${a.slice(0, 80)}`);
    await sts(ctx, "GetCallerIdentity", {});
  },
  async create(ctx): Promise<Lease> {
    const ttl = assertTtl(ctx.ttlSeconds);
    const mode = field(iamFields, ctx.config, "mode");
    const { userRegion } = iamEndpoint(ctx);
    const policyArns = list(ctx.config.policyArns);
    for (const a of policyArns) if (!ARN.test(a)) throw new DynamicError(`Not a policy ARN: ${a.slice(0, 80)}`);
    const policyDocument = ctx.config.policyDocument?.trim();
    if (policyDocument) parseJson(policyDocument, "Inline policy");

    if (mode === "assume-role") {
      const roleArn = req(ctx.config, "roleArn", "Role ARN");
      if (!ARN.test(roleArn)) throw new DynamicError("Role ARN looks wrong.");
      // STS sessions last 15 min – 12 h and can't be revoked individually.
      const duration = Math.min(Math.max(ttl, 900), 43200);
      if (duration !== ttl) log(ctx, `STS session duration adjusted to ${duration}s (allowed range 900–43200).`);
      const params: Record<string, string> = { RoleArn: roleArn, RoleSessionName: `keysquid-${shortLeaseId(ctx.leaseId)}`, DurationSeconds: String(duration) };
      if (ctx.config.externalId?.trim()) params.ExternalId = ctx.config.externalId.trim();
      if (policyDocument) params.Policy = policyDocument;
      policyArns.forEach((a, i) => (params[`PolicyArns.member.${i + 1}.arn`] = a));
      const { xml } = await sts(ctx, "AssumeRole", params);
      const accessKeyId = xmlText(xml, "AccessKeyId");
      const secretAccessKey = xmlText(xml, "SecretAccessKey");
      const sessionToken = xmlText(xml, "SessionToken");
      const exp = xmlText(xml, "Expiration");
      if (!accessKeyId || !secretAccessKey || !sessionToken) throw new DynamicError("STS AssumeRole returned no credentials.");
      return {
        values: { accessKeyId, secretAccessKey, sessionToken, region: userRegion },
        externalId: xmlText(xml, "AssumedRoleId") ?? accessKeyId,
        meta: { mode, roleArn },
        expiresAt: exp ? new Date(exp) : addSeconds(ctx.now, duration),
      };
    }

    const groups = list(ctx.config.groups);
    if (!policyArns.length && !policyDocument && !groups.length) throw new DynamicError("Give the IAM user at least one managed policy, inline policy or group.");
    const userName = generateUsername(ctx.leaseId);
    const expiresAt = addSeconds(ctx.now, ttl);
    const path = field(iamFields, ctx.config, "path");
    if (!/^\/([\x21-\x7E]+\/)?$/.test(path)) throw new DynamicError("IAM path must start and end with /.");
    const createParams: Record<string, string> = {
      UserName: userName,
      Path: path,
      "Tags.member.1.Key": "keysquid:lease-id",
      "Tags.member.1.Value": ctx.leaseId.slice(0, 256),
      "Tags.member.2.Key": "keysquid:expires-at",
      "Tags.member.2.Value": isoUtc(expiresAt),
    };
    const boundary = ctx.config.permissionsBoundary?.trim();
    if (boundary) {
      if (!ARN.test(boundary)) throw new DynamicError("Permissions boundary must be a policy ARN.");
      createParams.PermissionsBoundary = boundary;
    }
    await iam(ctx, "CreateUser", createParams);
    try {
      for (const arn of policyArns) await iam(ctx, "AttachUserPolicy", { UserName: userName, PolicyArn: arn });
      if (policyDocument) await iam(ctx, "PutUserPolicy", { UserName: userName, PolicyName: "keysquid-lease", PolicyDocument: policyDocument });
      for (const g of groups) await iam(ctx, "AddUserToGroup", { UserName: userName, GroupName: g });
      const { xml } = await iam(ctx, "CreateAccessKey", { UserName: userName });
      const accessKeyId = xmlText(xml, "AccessKeyId");
      const secretAccessKey = xmlText(xml, "SecretAccessKey");
      if (!accessKeyId || !secretAccessKey) throw new DynamicError("IAM CreateAccessKey returned no key.");
      log(ctx, `Created IAM user ${userName} with access key ${accessKeyId}.`);
      return { values: { accessKeyId, secretAccessKey, sessionToken: "", region: userRegion }, externalId: userName, meta: { mode: "iam-user", accessKeyId }, expiresAt };
    } catch (e) {
      await deleteIamUser({ ...ctx }, userName).catch(() => log(ctx, `Cleanup of ${userName} failed; it will be retried on revoke.`));
      throw e;
    }
  },
  async revoke(ctx, lease) {
    if (lease.meta.mode === "assume-role") {
      log(ctx, "STS sessions can't be revoked individually; it expires on its own.");
      return;
    }
    await deleteIamUser(ctx, assertGenerated(lease.externalId));
  },
  async renew(ctx, lease) {
    if (lease.meta.mode === "assume-role") throw new DynamicError("STS sessions can't be extended; request a new lease.");
    const r = await iam(ctx, "GetUser", { UserName: assertGenerated(lease.externalId) }, ["NoSuchEntity"]);
    if (r.code) throw new DynamicError(`${lease.externalId} no longer exists; issue a new lease.`, 404, "NOT_FOUND");
    return { expiresAt: addSeconds(ctx.now, assertTtl(ctx.ttlSeconds)) };
  },
};

// ── ElastiCache (Redis OSS / Valkey RBAC users) ───────────────────────────

/** Access strings: no password or state-changing tokens; Keysquid sets those. */
function accessString(raw: string): string {
  const tokens = raw.split(/\s+/).filter(Boolean);
  for (const t of tokens) if (/^[<>#!]/.test(t) || /^(nopass|resetpass|reset)$/i.test(t)) throw new DynamicError(`Access string token "${t.slice(0, 20)}" isn't allowed.`);
  if (!tokens.includes("on")) tokens.unshift("on");
  return tokens.join(" ");
}

const ecFields: DynamicField[] = [
  ...credFields,
  { key: "region", label: "Region", required: true, placeholder: "us-east-1" },
  { key: "userGroupId", label: "User group ID", required: true, help: "The user group attached to your replication group / serverless cache." },
  { key: "engine", label: "Engine", type: "select", default: "redis", options: [{ value: "redis", label: "Redis OSS" }, { value: "valkey", label: "Valkey" }] },
  { key: "accessString", label: "Access string", default: "on ~* +@read", help: "Redis ACL rules for lease users." },
];

async function ec(ctx: Ctx, action: string, params: Record<string, string>, okCodes?: string[]) {
  const region = awsRegion(req(ctx.config, "region", "Region"));
  return awsQuery({ endpoint: host("elasticache", region), region, service: "elasticache", action, version: "2015-02-02", params, creds: creds(ctx), okCodes });
}

export const awsElastiCacheDynamic: DynamicEngine = {
  id: "aws-elasticache",
  name: "AWS ElastiCache",
  category: "database",
  description: "Temporary ElastiCache (Redis OSS / Valkey) RBAC users added to a user group, removed and deleted when the lease ends.",
  docsUrl: "https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Clusters.RBAC.html",
  color: "#C925D1",
  beta: true,
  configFields: ecFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Give the Keysquid admin principal elasticache:CreateUser, elasticache:DeleteUser, elasticache:DescribeUsers, elasticache:ModifyUserGroup, elasticache:DescribeUserGroups and elasticache:AddTagsToResource, scoped to your user group and arn:aws:elasticache:<region>:<account>:user:kw-*.",
    "Lease users are added to the user group you choose; group changes take a few seconds to apply.",
  ],
  async validate(ctx) {
    accessString(field(ecFields, ctx.config, "accessString"));
    await ec(ctx, "DescribeUserGroups", { UserGroupId: req(ctx.config, "userGroupId", "User group ID") });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const groupId = req(ctx.config, "userGroupId", "User group ID");
    const id = generateUsername(ctx.leaseId, { sep: "-" });
    const password = generatePassword();
    await ec(ctx, "CreateUser", {
      UserId: id,
      UserName: id,
      Engine: field(ecFields, ctx.config, "engine"),
      "Passwords.member.1": password,
      AccessString: accessString(field(ecFields, ctx.config, "accessString")),
      "Tags.member.1.Key": "keysquid:lease-id",
      "Tags.member.1.Value": ctx.leaseId.slice(0, 256),
    });
    try {
      await settle(() => ec(ctx, "ModifyUserGroup", { UserGroupId: groupId, "UserIdsToAdd.member.1": id }), ["InvalidUserGroupState", "InvalidUserState"], ctx);
    } catch (e) {
      await awsElastiCacheDynamic.revoke(ctx, { externalId: id, meta: { userGroupId: groupId } }).catch(() => {});
      throw e;
    }
    return { values: { username: id, password }, externalId: id, meta: { userGroupId: groupId }, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const id = assertGenerated(lease.externalId);
    const groupId = lease.meta.userGroupId || req(ctx.config, "userGroupId", "User group ID");
    await settle(() => ec(ctx, "ModifyUserGroup", { UserGroupId: groupId, "UserIdsToRemove.member.1": id }, ["UserNotFound", "InvalidParameterValue", "UserGroupNotFound"]), ["InvalidUserGroupState"], ctx);
    const r = await settle(() => ec(ctx, "DeleteUser", { UserId: id }, ["UserNotFound"]), ["InvalidUserState"], ctx);
    if (r.code === "UserNotFound") log(ctx, `${id} is already gone.`);
  },
};

// ── MemoryDB (ACL users) ───────────────────────────────────────────────────

const mdbFields: DynamicField[] = [
  ...credFields,
  { key: "region", label: "Region", required: true, placeholder: "us-east-1" },
  { key: "aclName", label: "ACL name", required: true, help: "The ACL attached to your MemoryDB cluster." },
  { key: "accessString", label: "Access string", default: "on ~* &* +@read" },
];

async function mdb<T = Record<string, unknown>>(ctx: Ctx, op: string, body: unknown, okCodes?: string[]) {
  const region = awsRegion(req(ctx.config, "region", "Region"));
  return awsJson<T>({ endpoint: host("memory-db", region), region, service: "memorydb", target: `AmazonMemoryDB.${op}`, body, creds: creds(ctx), okCodes });
}

export const awsMemoryDbDynamic: DynamicEngine = {
  id: "aws-memorydb",
  name: "AWS MemoryDB",
  category: "database",
  description: "Temporary MemoryDB users added to a cluster ACL, removed and deleted when the lease ends.",
  docsUrl: "https://docs.aws.amazon.com/memorydb/latest/devguide/clusters.acls.html",
  color: "#C925D1",
  beta: true,
  configFields: mdbFields,
  outputs: [
    { key: "username", label: "Username" },
    { key: "password", label: "Password" },
  ],
  setup: [
    "Give the Keysquid admin principal memorydb:CreateUser, memorydb:DeleteUser, memorydb:DescribeUsers, memorydb:UpdateAcl, memorydb:DescribeACLs and memorydb:TagResource, scoped to your ACL and arn:aws:memorydb:<region>:<account>:user/kw-*.",
  ],
  async validate(ctx) {
    accessString(field(mdbFields, ctx.config, "accessString"));
    await mdb(ctx, "DescribeACLs", { ACLName: req(ctx.config, "aclName", "ACL name") });
  },
  async create(ctx) {
    const ttl = assertTtl(ctx.ttlSeconds);
    const acl = req(ctx.config, "aclName", "ACL name");
    const name = generateUsername(ctx.leaseId, { sep: "-" });
    const password = generatePassword();
    await mdb(ctx, "CreateUser", {
      UserName: name,
      AuthenticationMode: { Type: "password", Passwords: [password] },
      AccessString: accessString(field(mdbFields, ctx.config, "accessString")),
      Tags: [{ Key: "keysquid:lease-id", Value: ctx.leaseId.slice(0, 256) }],
    });
    try {
      await settle(() => mdb(ctx, "UpdateACL", { ACLName: acl, UserNamesToAdd: [name] }), ["InvalidACLStateFault", "InvalidUserStateFault"], ctx);
    } catch (e) {
      await awsMemoryDbDynamic.revoke(ctx, { externalId: name, meta: { aclName: acl } }).catch(() => {});
      throw e;
    }
    return { values: { username: name, password }, externalId: name, meta: { aclName: acl }, expiresAt: addSeconds(ctx.now, ttl) };
  },
  async revoke(ctx, lease) {
    const name = assertGenerated(lease.externalId);
    const acl = lease.meta.aclName || req(ctx.config, "aclName", "ACL name");
    await settle(() => mdb(ctx, "UpdateACL", { ACLName: acl, UserNamesToRemove: [name] }, ["UserNotFoundFault", "InvalidParameterValueException", "ACLNotFoundFault"]), ["InvalidACLStateFault"], ctx);
    const r = await settle(() => mdb(ctx, "DeleteUser", { UserName: name }, ["UserNotFoundFault"]), ["InvalidUserStateFault"], ctx);
    if (r.code) log(ctx, `${name} is already gone.`);
  },
};

export const awsEngines = [awsIamDynamic, awsElastiCacheDynamic, awsMemoryDbDynamic];
