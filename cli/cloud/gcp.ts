/** Cloud check for Google Cloud, with the `gcloud` command in Google Cloud Shell. */
import { ANYWHERE, Notes, daysSince, doorsIn, each, list, months, type Report, type Run } from "./shared";

const EVERYONE = new Set(["allUsers", "allAuthenticatedUsers"]);
const ports = (p: string): [number, number] => { const [a, b] = p.split("-").map(Number) as [number, number | undefined]; return [a, b ?? a]; };

export async function checkGcp(gcloud: Run, now = Date.now(), say: (m: string) => void = () => {}): Promise<Report> {
  const J = (...a: string[]) => gcloud([...a, "--format=json"]) as Promise<any>, n = new Notes(); // eslint-disable-line @typescript-eslint/no-explicit-any
  const who = String((await gcloud(["config", "get-value", "account"]).catch(() => "")) ?? "").trim(), projects = list(await J("projects", "list")).filter((p) => p.lifecycleState !== "DELETE_REQUESTED").map((p) => p.projectId as string).filter((p) => !p.startsWith("sys-")).slice(0, 60);
  if (!projects.length) throw new Error("No project found. Sign in with the account your company's Google Cloud is on.");
  const org = list(await J("organizations", "list").catch(() => []))[0], company = (org?.displayName as string | undefined) ?? who.split("@")[1] ?? "";
  say(`Looking at ${projects.length} project${projects.length === 1 ? "" : "s"}`);
  await each(projects, 4, async (p) => {
    const P = (...a: string[]) => J(...a, `--project=${p}`), at = projects.length > 1 ? `, in ${p}` : "";
    await n.part(["gcp.private-owner", "gcp.robot-owner"], async () => {
      for (const b of list((await J("projects", "get-iam-policy", p)).bindings)) {
        if (!/^roles\/(owner|editor)$/.test(b.role)) continue; const can = b.role === "roles/owner" ? "Owner" : "Editor";
        for (const m of list(b.members) as string[]) { const [kind, mail = ""] = m.split(":"); if (kind === "user" && /@(gmail|googlemail|outlook|hotmail|yahoo|icloud)\./i.test(mail)) n.add("gcp.private-owner", `${p}:${mail}`, mail, `${can}${at}`); else if (kind === "serviceAccount" && /-compute@developer\.gserviceaccount\.com$|@appspot\.gserviceaccount\.com$/.test(mail)) n.add("gcp.robot-owner", `${p}:${mail}`, p, "The standard account of your servers can change everything"); }
      }
    });
    await n.part(["gcp.open-door"], async () => {
      const rules = list(await P("compute", "firewall-rules", "list")).filter((r) => r.direction === "INGRESS" && !r.disabled && list(r.sourceRanges).some((c) => ANYWHERE.has(c))); if (!rules.length) return;
      const pcs = list(await P("compute", "instances", "list")).filter((i) => i.status === "RUNNING" && list(i.networkInterfaces).some((x) => list(x.accessConfigs).some((c) => c.natIP)));
      for (const r of rules) {
        const doors = [...new Set(list(r.allowed).flatMap((a) => (a.IPProtocol === "all" ? ["every door"] : a.IPProtocol === "tcp" ? (a.ports ? list(a.ports).flatMap((x) => doorsIn(...ports(x))) : ["every door"]) : [])))], tags = list(r.targetTags) as string[];
        const hit = pcs.filter((i) => list(i.networkInterfaces).some((x) => x.network === r.network) && (!tags.length || tags.some((t) => list(i.tags?.items).includes(t)))); if (doors.length && hit.length) n.add("gcp.open-door", `${p}:${r.name}`, r.name, `Open to the whole internet: ${doors.join(", ")}, on ${hit.length === 1 ? hit[0].name : `${hit.length} servers`}${at}`);
      }
    });
    await n.part(["gcp.public-files"], async () => { for (const b of list(await P("storage", "buckets", "list"))) { const name = String(b.name ?? b.id ?? "").replace(/^gs:\/\//, "").replace(/\/$/, ""); if (!name || b.public_access_prevention === "enforced" || b.iamConfiguration?.publicAccessPrevention === "enforced") continue; const pol = await J("storage", "buckets", "get-iam-policy", `gs://${name}`).catch(() => null); if (list(pol?.bindings).some((x) => list(x.members).some((m) => EVERYONE.has(m)))) n.add("gcp.public-files", name, name, `Anyone on the internet can open it${at}`); } });
    await n.part(["gcp.public-db"], async () => { for (const d of list(await P("sql", "instances", "list"))) if (list(d.settings?.ipConfiguration?.authorizedNetworks).some((x) => ANYWHERE.has(x.value))) n.add("gcp.public-db", `${p}:${d.name}`, d.name, `The whole internet may knock${at}`); });
    await n.part(["gcp.old-key"], async () => { await each(list(await P("iam", "service-accounts", "list")).filter((a) => !a.disabled).map((a) => a.email as string).slice(0, 80), 4, async (mail) => { for (const k of list(await P("iam", "service-accounts", "keys", "list", `--iam-account=${mail}`, "--managed-by=user").catch(() => []))) { const d = daysSince(k.validAfterTime, now); if (!k.disabled && d !== null && d > 90) n.add("gcp.old-key", String(k.name ?? mail).split("/").at(-1)!, mail.split("@")[0]!, `${months(d)}${at}`); } }); });
  });
  return n.report("gcp", { id: org?.name?.split("/")[1] ?? projects.sort()[0]!, name: company || projects[0]! });
}
