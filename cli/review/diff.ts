/** Unified diff parsing for the reviewer: which files changed, which lines, and which lines GitHub lets us comment on. */

export type DiffLine = { kind: "add" | "del" | "ctx"; text: string; oldLine?: number; newLine?: number };
export type Hunk = { oldStart: number; newStart: number; header: string; lines: DiffLine[] };
export type FileDiff = { path: string; oldPath?: string; status: "added" | "deleted" | "modified" | "renamed"; binary: boolean; hunks: Hunk[] };

/** Parse `git diff` output (any number of files). */
export function parseDiff(diff: string): FileDiff[] {
  const files: FileDiff[] = [];
  let cur: FileDiff | null = null;
  let hunk: Hunk | null = null;
  let oldNo = 0, newNo = 0;
  const unquote = (p: string) => (p.startsWith('"') ? JSON.parse(p) as string : p);
  const strip = (p: string) => unquote(p).replace(/^[ab]\//, "");
  for (const raw of diff.replace(/\r?\n$/, "").split(/\r?\n/)) {
    if (raw.startsWith("diff --git ")) {
      const m = /^diff --git (\S+|"[^"]+") (\S+|"[^"]+")$/.exec(raw);
      cur = { path: m ? strip(m[2]!) : raw.slice(11), status: "modified", binary: false, hunks: [] };
      if (m && strip(m[1]!) !== strip(m[2]!)) cur.oldPath = strip(m[1]!);
      files.push(cur);
      hunk = null;
      continue;
    }
    if (!cur) continue;
    if (!hunk) {
      if (raw.startsWith("new file mode")) cur.status = "added";
      else if (raw.startsWith("deleted file mode")) cur.status = "deleted";
      else if (raw.startsWith("rename from ")) { cur.status = "renamed"; cur.oldPath = raw.slice(12); }
      else if (raw.startsWith("rename to ")) cur.path = raw.slice(10);
      else if (raw.startsWith("Binary files ") || raw.startsWith("GIT binary patch")) cur.binary = true;
      else if (raw.startsWith("+++ ")) { const p = raw.slice(4); if (p !== "/dev/null") cur.path = strip(p); }
    }
    const h = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@(.*)$/.exec(raw);
    if (h) {
      oldNo = Number(h[1]);
      newNo = Number(h[2]);
      hunk = { oldStart: oldNo, newStart: newNo, header: h[3]!.trim(), lines: [] };
      cur.hunks.push(hunk);
      continue;
    }
    if (!hunk) continue;
    if (raw.startsWith("+")) hunk.lines.push({ kind: "add", text: raw.slice(1), newLine: newNo++ });
    else if (raw.startsWith("-")) hunk.lines.push({ kind: "del", text: raw.slice(1), oldLine: oldNo++ });
    else if (raw.startsWith(" ")) hunk.lines.push({ kind: "ctx", text: raw.slice(1), oldLine: oldNo++, newLine: newNo++ });
    else if (raw === "") {
      // A blank context line can arrive without its leading space after some tools trim the diff.
      hunk.lines.push({ kind: "ctx", text: "", oldLine: oldNo++, newLine: newNo++ });
    }
    // "\ No newline at end of file" and anything else: ignored.
  }
  return files;
}

/** New-file line numbers GitHub accepts an inline comment on (added and context lines inside a hunk). */
export function commentableLines(f: FileDiff): Set<number> {
  const s = new Set<number>();
  for (const h of f.hunks) for (const l of h.lines) if (l.newLine !== undefined) s.add(l.newLine);
  return s;
}

export function addedLines(f: FileDiff): { line: number; text: string }[] {
  const out: { line: number; text: string }[] = [];
  for (const h of f.hunks) for (const l of h.lines) if (l.kind === "add") out.push({ line: l.newLine!, text: l.text });
  return out;
}

export const changedLineCount = (f: FileDiff) => f.hunks.reduce((n, h) => n + h.lines.filter((l) => l.kind !== "ctx").length, 0);

/** The diff of one file as the model reads it: every new-side line numbered, deleted lines marked. */
export function renderFileDiff(f: FileDiff, maxLines = 1500): string {
  const head = `### ${f.path}${f.oldPath && f.oldPath !== f.path ? ` (renamed from ${f.oldPath})` : ""} [${f.status}]`;
  if (f.binary) return `${head}\n(binary file, not shown)`;
  const out: string[] = [head];
  let n = 0;
  for (const h of f.hunks) {
    out.push(`@@ ${h.header}`.trimEnd());
    for (const l of h.lines) {
      if (++n > maxLines) { out.push(`… (${changedLineCount(f)} changed lines in this file; the rest is cut, read the file for more)`); return out.join("\n"); }
      if (l.kind === "del") out.push(`     - ${l.text}`);
      else out.push(`${String(l.newLine).padStart(5)} ${l.kind === "add" ? "+" : " "} ${l.text}`);
    }
  }
  return out.join("\n");
}
