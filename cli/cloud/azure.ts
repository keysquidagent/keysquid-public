/** Cloud check for Microsoft Azure, with the `az` command in Azure Cloud Shell. */
import { ANYWHERE, Notes, doorsIn, each, list, type Report, type Run } from "./shared";

const span = (p: string): [number, number] => { if (p === "*") return [0, 65535]; const [a, b] = p.split("-").map(Number) as [number, number | undefined]; return [a, b ?? a]; };

export async function checkAzure(az: Run, _now = Date.now(), say: (m: string) => void = () => {}): Promise<Report> {
  const J = (...a: string[]) => az([...a, "--output", "json"]) as Promise<any>, n = new Notes(); // eslint-disable-line @typescript-eslint/no-explicit-any
  const me = await J("account", "show"), subs = list(await J("account", "list").catch(() => [me])).filter((s) => s.state === "Enabled" && s.tenantId === me.tenantId).slice(0, 30), all = subs.length ? subs : [me];
  say(`Looking at ${all.length} subscription${all.length === 1 ? "" : "s"}`);
  await each(all, 3, async (s) => {
    const S = (...a: string[]) => J(...a, "--subscription", s.id), at = all.length > 1 ? `, in ${s.name}` : "";
    await n.part(["azure.open-door"], async () => {
      for (const g of list(await S("network", "nsg", "list"))) {
        if (!list(g.networkInterfaces).length && !list(g.subnets).length) continue;
        const doors = new Set<string>();
        for (const r of list(g.securityRules)) { if (r.access !== "Allow" || r.direction !== "Inbound" || !["Tcp", "*", "TCP"].includes(r.protocol)) continue; if (![r.sourceAddressPrefix, ...list(r.sourceAddressPrefixes)].some((x) => ANYWHERE.has(String(x ?? "").toLowerCase()))) continue; for (const p of [r.destinationPortRange, ...list(r.destinationPortRanges)].filter(Boolean)) for (const d of doorsIn(...span(p))) doors.add(d); }
        if (doors.size) n.add("azure.open-door", g.id, g.name, `Open to the whole internet: ${[...doors].join(", ")}${at}`);
      }
    });
    await n.part(["azure.public-files"], async () => { for (const a of list(await S("storage", "account", "list"))) if (a.allowBlobPublicAccess === true && a.publicNetworkAccess !== "Disabled") n.add("azure.public-files", a.id, a.name, `Files in it can be made public${at}`); });
    await n.part(["azure.public-db"], async () => {
      const open = (r: any) => (r.startIpAddress === "0.0.0.0" && r.endIpAddress === "255.255.255.255"); // eslint-disable-line @typescript-eslint/no-explicit-any
      for (const d of list(await S("sql", "server", "list"))) if (d.publicNetworkAccess !== "Disabled" && list(await S("sql", "server", "firewall-rule", "list", "--server", d.name, "--resource-group", d.resourceGroup).catch(() => [])).some(open)) n.add("azure.public-db", d.id, d.name, `The whole internet may knock${at}`);
      for (const k of ["postgres", "mysql"]) for (const d of list(await S(k, "flexible-server", "list").catch(() => []))) if (list(await S(k, "flexible-server", "firewall-rule", "list", "--name", d.name, "--resource-group", d.resourceGroup).catch(() => [])).some(open)) n.add("azure.public-db", d.id, d.name, `The whole internet may knock${at}`);
    });
    await n.part(["azure.guest-owner", "azure.many-owners"], async () => {
      const o = list(await S("role", "assignment", "list", "--role", "Owner", "--scope", `/subscriptions/${s.id}`)).filter((r) => r.principalType === "User"), names = [...new Set(o.map((r) => String(r.principalName ?? "")))].filter(Boolean);
      for (const x of names) if (/#EXT#/i.test(x)) { const mail = x.split("#EXT#")[0]!.replace(/_([^_]+)$/, "@$1"); n.add("azure.guest-owner", `${s.id}:${x}`, mail, `Owner${at}`); }
      if (names.length > 4) n.add("azure.many-owners", s.id, `${names.length} people`, `${names.slice(0, 6).map((x) => x.split("#EXT#")[0]).join(", ")}${at}`);
    });
  });
  return n.report("azure", { id: String(me.tenantId), name: String(me.tenantDefaultDomain ?? me.tenantDisplayName ?? me.name) });
}
