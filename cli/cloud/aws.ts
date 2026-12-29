/** Cloud check for Amazon Web Services, with the `aws` command in AWS CloudShell. */
import { ANYWHERE, Notes, daysSince, doorsIn, each, list, months, type Report, type Run } from "./shared";

/** The credential report is a CSV with a header line. */
export function csv(text: string): Record<string, string>[] { const [head, ...rows] = text.trim().split(/\r?\n/).map((l) => l.split(",")); return rows.map((r) => Object.fromEntries(head!.map((h, i) => [h, r[i] ?? ""]))); }

export async function checkAws(aws: Run, now = Date.now(), say: (m: string) => void = () => {}): Promise<Report> {
  const J = (...a: string[]) => aws([...a, "--output", "json"]) as Promise<any>, n = new Notes(); // eslint-disable-line @typescript-eslint/no-explicit-any
  const me = await J("sts", "get-caller-identity"), alias = await J("iam", "list-account-aliases").then((r) => list(r?.AccountAliases)[0] as string | undefined, () => undefined), id = String(me.Account);
  say("Looking at who can get in");
  await n.part(["aws.root-2step", "aws.root-key"], async () => { const s = (await J("iam", "get-account-summary")).SummaryMap; if (!s.AccountMFAEnabled) n.add("aws.root-2step", "root", "The main account"); if (s.AccountAccessKeysPresent) n.add("aws.root-key", "root", "The main account"); });
  await n.part(["aws.2step", "aws.old-key", "aws.unused-key"], async () => {
    for (let i = 0; i < 12; i++) { const r = await J("iam", "generate-credential-report"); if (r.State === "COMPLETE") break; await new Promise((k) => setTimeout(k, 1500)); }
    for (const u of csv(Buffer.from((await J("iam", "get-credential-report")).Content, "base64").toString("utf8"))) {
      if (u.user === "<root_account>") continue;
      if (u.password_enabled === "true" && u.mfa_active !== "true") n.add("aws.2step", u.user!, u.user!);
      for (const k of ["1", "2"]) {
        if (u[`access_key_${k}_active`] !== "true") continue;
        const made = daysSince(u[`access_key_${k}_last_rotated`], now) ?? 0, used = daysSince(u[`access_key_${k}_last_used_date`], now);
        if (made > 90 && (used === null || used > 90)) n.add("aws.unused-key", `${u.user}:${k}`, u.user!, used === null ? "Never used" : `Last used ${Math.round(used / 30)} months ago`); else if (made > 90) n.add("aws.old-key", `${u.user}:${k}`, u.user!, months(made));
      }
    }
  });
  await n.part(["aws.many-admins"], async () => { const r = await J("iam", "list-entities-for-policy", "--policy-arn", "arn:aws:iam::aws:policy/AdministratorAccess", "--entity-filter", "User"), a = list(r?.PolicyUsers).map((u) => u.UserName as string); if (a.length > 4) n.add("aws.many-admins", "account", `${a.length} people`, a.slice(0, 8).join(", ")); });
  say("Looking for files that are open to everyone");
  await n.part(["aws.public-files"], async () => {
    const off = (b: any) => !(b?.BlockPublicAcls && b?.IgnorePublicAcls && b?.BlockPublicPolicy && b?.RestrictPublicBuckets); // eslint-disable-line @typescript-eslint/no-explicit-any
    const whole = await J("s3control", "get-public-access-block", "--account-id", id).then((r) => r.PublicAccessBlockConfiguration, () => null); if (whole && !off(whole)) return;
    await each(list((await J("s3api", "list-buckets")).Buckets).map((b) => b.Name as string), 6, async (b) => {
      const own = await J("s3api", "get-public-access-block", "--bucket", b).then((r) => r.PublicAccessBlockConfiguration, () => null); if (own && !off(own)) return;
      const byRule = !(own?.RestrictPublicBuckets || whole?.RestrictPublicBuckets) && (await J("s3api", "get-bucket-policy-status", "--bucket", b).then((r) => !!r.PolicyStatus?.IsPublic, () => false));
      const byList = !(own?.IgnorePublicAcls || whole?.IgnorePublicAcls) && (await J("s3api", "get-bucket-acl", "--bucket", b).then((r) => list(r.Grants).some((g) => /\/groups\/global\/(AllUsers|AuthenticatedUsers)$/.test(g.Grantee?.URI ?? "")), () => false));
      if (byRule || byList) n.add("aws.public-files", b, b, "Anyone on the internet can open it");
    });
  });
  const regions = await J("ec2", "describe-regions").then((r) => list(r.Regions).map((x) => x.RegionName as string), () => [] as string[]);
  if (!regions.length) for (const x of ["aws.open-door", "aws.public-db", "aws.public-copy", "aws.no-record", "aws.no-alarm"]) n.skipped.set(x, "You are not allowed to see this");
  say(`Looking for open doors in ${regions.length} places around the world`);
  let trail = false, alarm = false, looked = 0;
  await each(regions, 5, async (r) => {
    const R = (...a: string[]) => J(...a, "--region", r);
    await n.part(["aws.open-door"], async () => {
      const g = list((await R("ec2", "describe-security-groups")).SecurityGroups).flatMap((s) => list(s.IpPermissions).filter((p) => [...list(p.IpRanges).map((x) => x.CidrIp), ...list(p.Ipv6Ranges).map((x) => x.CidrIpv6)].some((c) => ANYWHERE.has(c))).flatMap((p) => (p.IpProtocol === "-1" ? ["every door"] : p.IpProtocol === "tcp" || p.IpProtocol === "6" ? doorsIn(p.FromPort ?? 0, p.ToPort ?? 65535) : [])).map((d) => [s.GroupId as string, s.GroupName as string, d as string] as const)); if (!g.length) return;
      // Only doors of something that is really reachable from the internet.
      const out = new Set(list((await R("ec2", "describe-network-interfaces")).NetworkInterfaces).filter((i) => i.Association?.PublicIp).flatMap((i) => list(i.Groups).map((x) => x.GroupId as string)));
      for (const [gid, name] of new Map(g.map((x) => [x[0], x[1]]))) if (out.has(gid)) n.add("aws.open-door", gid, name, `Open to the whole internet: ${[...new Set(g.filter((x) => x[0] === gid).map((x) => x[2]))].join(", ")} (${r})`);
    });
    await n.part(["aws.public-db", "aws.open-text-db"], async () => { for (const db of list((await R("rds", "describe-db-instances")).DBInstances)) { if (db.PubliclyAccessible) n.add("aws.public-db", `${r}:${db.DBInstanceIdentifier}`, db.DBInstanceIdentifier, `Can be reached from the internet (${r})`); if (db.StorageEncrypted === false) n.add("aws.open-text-db", `${r}:${db.DBInstanceIdentifier}`, db.DBInstanceIdentifier, r); } });
    await n.part(["aws.public-copy"], async () => { for (const s of list((await R("ec2", "describe-snapshots", "--owner-ids", "self", "--restorable-by-user-ids", "all")).Snapshots)) n.add("aws.public-copy", s.SnapshotId, s.Description || s.SnapshotId, `Any AWS customer can copy it (${r})`); });
    trail ||= await R("cloudtrail", "describe-trails").then((x) => list(x.trailList).some((k) => k.IsMultiRegionTrail || k.HomeRegion === r), () => false); alarm ||= await R("guardduty", "list-detectors").then((x) => list(x.DetectorIds).length > 0, () => false); looked++;
  });
  if (looked && !trail) n.add("aws.no-record", "account", "This account"); if (looked && !alarm) n.add("aws.no-alarm", "account", "This account");
  return n.report("aws", { id, name: alias ?? id });
}
