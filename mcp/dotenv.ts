/**
 * .env parsing and rewriting for import_env / fix_leak. Values stay inside
 * the MCP process: callers send them to the agent and return names only.
 */

export type EnvEntry = { key: string; value: string; line: number };

const KEY = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;

export function parseDotenv(text: string): EnvEntry[] {
  const out: EnvEntry[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(raw);
    if (!m || !KEY.test(m[1]!)) continue;
    let v = m[2]!;
    const q = v[0];
    if (q === '"' || q === "'" || q === "`") {
      // Quoted, possibly over several lines.
      let body = v.slice(1);
      let end = findClose(body, q);
      let j = i;
      while (end < 0 && j + 1 < lines.length) {
        j++;
        body += "\n" + lines[j];
        end = findClose(body, q);
      }
      if (end < 0) continue;
      v = body.slice(0, end);
      if (q === '"') v = v.replace(/\\n/g, "\n").replace(/\\r/g, "\r").replace(/\\t/g, "\t").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
      out.push({ key: m[1]!, value: v, line: i + 1 });
      i = j;
      continue;
    }
    v = v.replace(/\s+#.*$/, "").trim();
    out.push({ key: m[1]!, value: v, line: i + 1 });
  }
  // The last definition wins, as in dotenv.
  const seen = new Map<string, EnvEntry>();
  for (const e of out) seen.set(e.key, e);
  return [...seen.values()];
}

function findClose(s: string, q: string) {
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "\\" && q === '"') {
      i++;
      continue;
    }
    if (s[i] === q) return i;
  }
  return -1;
}

/**
 * Remove the values of `keys` from a .env file. "comment" leaves
 * `# KEY: moved to Keysquid (where)` in place; "blank" leaves `KEY=`.
 */
export function rewriteDotenv(text: string, keys: Set<string>, mode: "comment" | "blank", where: string): string {
  const lines = text.split(/\r?\n/);
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!;
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/.exec(raw);
    if (!m || !keys.has(m[1]!)) {
      out.push(raw);
      continue;
    }
    // Skip continuation lines of a multi-line quoted value.
    const q = m[2]![0];
    if (q === '"' || q === "'" || q === "`") {
      let body = m[2]!.slice(1);
      while (findClose(body, q) < 0 && i + 1 < lines.length) body += "\n" + lines[++i];
    }
    out.push(mode === "comment" ? `# ${m[1]}: moved to Keysquid (${where}). Run with \`keysquid run\` or read it from your agent.` : `${m[1]}=`);
  }
  return out.join("\n");
}
