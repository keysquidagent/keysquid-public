/**
 * Keysquid cloud check. Run this in your cloud's own terminal (AWS CloudShell, Google Cloud Shell, Azure Cloud Shell):
 *
 *   curl -fsSL https://keysquid.com/check/cloud.mjs -o check.mjs && node check.mjs <your line's code>
 *
 * It only reads settings, with the cloud's own command and the rights you have there. It changes nothing, sends no
 * keys, passwords, files or data, and Keysquid gets no access to your cloud: only the list of what is open goes to
 * your Keysquid page. This file is all of it: read it first if you like.
 */
import { execFileSync } from "node:child_process";
import { checkAws } from "./aws";
import { checkAzure } from "./azure";
import { checkGcp } from "./gcp";
import { runner, type Report } from "./shared";

const has = (cmd: string) => { try { execFileSync(process.platform === "win32" ? "where" : "which", [cmd], { stdio: "ignore" }); return true; } catch { return false; } };
/** Which cloud's terminal is this? Google's has `aws`-like tools installed too, so the terminal's own marks go first. */
export function whichCloud(env: NodeJS.ProcessEnv, there: (cmd: string) => boolean = has): Report["kind"] | null {
  if (env.CLOUD_SHELL === "true" || env.GOOGLE_CLOUD_SHELL || env.DEVSHELL_PROJECT_ID) return "gcp"; if (env.AZUREPS_HOST_ENVIRONMENT || env.ACC_CLOUD || env.ACC_TERM_ID) return "azure"; if (/CloudShell/i.test(env.AWS_EXECUTION_ENV ?? "")) return "aws";
  const c = (["aws", "gcloud", "az"] as const).filter(there); return c.length === 1 ? ({ aws: "aws", gcloud: "gcp", az: "azure" } as const)[c[0]!] : null;
}

async function main() {
  const args = process.argv.slice(2), token = args.find((a) => /^ksc_[A-Za-z0-9_-]{20,}$/.test(a)), want = args.find((a): a is Report["kind"] => ["aws", "gcp", "azure"].includes(a)), base = (process.env.KEYSQUID_URL ?? "https://keysquid.com").replace(/\/$/, ""), say = (m: string) => console.log(`  ${m}`);
  if (!token && !args.includes("--print")) throw new Error("The code is missing. Copy the whole line from your Keysquid page, Company check.");
  const kind = want ?? whichCloud(process.env); if (!kind) throw new Error("Add which cloud this is: aws, gcp or azure.");
  console.log(`\nKeysquid is looking at ${{ aws: "Amazon Web Services", gcp: "Google Cloud", azure: "Microsoft Azure" }[kind]}. It only reads, nothing changes.\n`);
  const r = await { aws: () => checkAws(runner("aws"), Date.now(), say), gcp: () => checkGcp(runner("gcloud"), Date.now(), say), azure: () => checkAzure(runner("az"), Date.now(), say) }[kind]();
  if (args.includes("--print")) { console.log(JSON.stringify(r, null, 2)); return; }
  const s = await fetch(`${base}/api/check/report`, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, body: JSON.stringify(r), signal: AbortSignal.timeout(30_000) }), j = (await s.json().catch(() => ({}))) as { error?: string };
  if (!s.ok) throw new Error(j.error ?? `Keysquid didn't accept the result (${s.status}).`);
  console.log(`\nDone. ${r.findings.length ? `${r.findings.length} thing${r.findings.length === 1 ? "" : "s"} to look at` : "Nothing is open"}. See ${base}/app/check\n`);
}
if (!process.env.VITEST) main().catch((e) => { console.error(`\n${(e as Error).message}\n`); process.exit(1); });
