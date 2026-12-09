/**
 * JSON over the agent API turns Dates into ISO strings. Both sides revive
 * them: any string field whose name ends in At / Until / After / End and
 * looks like an ISO timestamp, plus a few known argument positions.
 */
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
const DATE_KEY = /(At|Until|After|End|^now|^until|^cutoff|^createdAt)$/;

export function reviveDates(v: unknown, key = ""): unknown {
  if (typeof v === "string") return ISO.test(v) && (DATE_KEY.test(key) || key === "") ? new Date(v) : v;
  if (Array.isArray(v)) return v.map((x) => reviveDates(x, ""));
  if (v && typeof v === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) out[k] = k === "steps" || k === "meta" || k === "externalMeta" || k === "config" || k === "limits" || k === "target" || k === "mapping" || k === "result" || k === "payload" ? x : reviveDates(x, k);
    return out;
  }
  return v;
}
