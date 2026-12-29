/** Cloud check: runs in the cloud's own terminal with the cloud's own command, as the person who is signed in there. Read-only. */
import { execFile } from "node:child_process";

export type Found = { check: string; subject: string; detail: { name: string; note?: string } };
export type Report = { kind: "aws" | "gcp" | "azure"; account: { id: string; name: string }; findings: Found[]; skipped: { id: string; why: string }[] };
/** Runs one command and gives back what it answers (JSON or text). Throws when it fails. */
export type Run = (args: string[]) => Promise<unknown>;

export const runner = (cmd: string): Run => (args) =>
  new Promise((ok, no) => {
    // No shell in between: every part goes to the command as it is.
    execFile(cmd, args, { maxBuffer: 64 * 1024 * 1024, timeout: 90_000, env: { ...process.env, AWS_PAGER: "", CLOUDSDK_CORE_DISABLE_PROMPTS: "1", AZURE_CORE_ONLY_SHOW_ERRORS: "1" } }, (e, out, err) => {
      if (e) return no(Object.assign(new Error((err || e.message).trim().split("\n").at(-1)!.slice(0, 200)), { off: /not enabled|has not been used|is disabled|accessNotConfigured|SERVICE_DISABLED|not registered to use/i.test(err), denied: /AccessDenied|not authorized|UnauthorizedOperation|PERMISSION_DENIED|Forbidden|AuthorizationFailed|does not have permission/i.test(err) }));
      const t = out.trim(); try { ok(t ? JSON.parse(t) : null); } catch { ok(t); }
    });
  });

export async function each<T>(list: T[], n: number, f: (x: T) => Promise<void>): Promise<void> { const todo = [...list]; await Promise.all(Array.from({ length: Math.min(n, todo.length) }, async () => { for (let x = todo.shift(); x !== undefined; x = todo.shift()) await f(x); })); }

/** Doors that should never be open to the whole internet, and what is behind them. */
export const DOORS: Record<number, string> = { 22: "remote control (SSH)", 3389: "remote desktop", 5900: "remote desktop (VNC)", 3306: "MySQL database", 5432: "Postgres database", 1433: "SQL Server database", 1521: "Oracle database", 27017: "MongoDB database", 6379: "Redis database", 9200: "Elasticsearch", 11211: "Memcached", 5439: "Redshift database", 2375: "Docker" };
export const doorsIn = (from: number, to: number): string[] => { const d = Object.entries(DOORS).filter(([p]) => +p >= from && +p <= to).map(([, n]) => n); return d.length > 4 ? ["every door"] : d; };
export const ANYWHERE = new Set(["0.0.0.0/0", "::/0", "*", "internet", "any"]);
export const daysSince = (iso: string | undefined | null, now: number) => { const t = Date.parse(iso ?? ""); return Number.isFinite(t) ? Math.floor((now - t) / 86_400_000) : null; };
export const months = (days: number) => (days >= 60 ? `${Math.round(days / 30)} months old` : `${days} days old`);
export const list = (v: unknown): any[] => (Array.isArray(v) ? v : []); // eslint-disable-line @typescript-eslint/no-explicit-any
/** Collects what was found; a part that isn't allowed or isn't switched on is skipped and says why. */
export class Notes {
  findings: Found[] = []; skipped = new Map<string, string>();
  add(check: string, subject: string, name: string, note?: string) { if (!this.findings.some((f) => f.check === check && f.subject === subject)) this.findings.push({ check, subject, detail: { name: name.slice(0, 120), ...(note ? { note: note.slice(0, 200) } : {}) } }); }
  /** A service that isn't switched on has nothing open in it: that is fine, not skipped. */
  async part(ids: string[], f: () => Promise<void>) { try { await f(); } catch (e) { if ((e as { off?: boolean }).off) return; for (const id of ids) this.skipped.set(id, (e as { denied?: boolean }).denied ? "You are not allowed to see this" : "Couldn't be read"); } }
  report(kind: Report["kind"], account: Report["account"]): Report { return { kind, account, findings: this.findings, skipped: [...this.skipped].map(([id, why]) => ({ id, why })) }; }
}
