/** Parse a .env file (KEY=value, quotes, `export`, comments, multi-line double-quoted values). */
export function parseDotenv(text: string): { key: string; value: string }[] {
  const out: { key: string; value: string }[] = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/.exec(line);
    if (!m) continue;
    let v = m[2]!;
    if (v.startsWith('"')) {
      let buf = v.slice(1);
      while (!/(^|[^\\])"\s*(#.*)?$/.test(buf) && i + 1 < lines.length) buf += "\n" + lines[++i];
      buf = buf.replace(/"\s*(#.*)?$/, "");
      v = buf.replace(/\\n/g, "\n").replace(/\\"/g, '"').replace(/\\\\/g, "\\");
    } else if (v.startsWith("'")) {
      v = v.slice(1).replace(/'\s*(#.*)?$/, "");
    } else {
      v = v.replace(/\s+#.*$/, "").trim();
    }
    out.push({ key: m[1]!, value: v });
  }
  return out;
}

/**
 * Lines that look like an assignment but whose name can't be used (1BAD-NAME=…),
 * so the import can say "skipped: invalid name" instead of dropping them
 * silently. Returns the names only (never a value), cut to 40 characters.
 * Continuation lines of a multi-line quoted value are not looked at.
 */
export function invalidDotenvNames(text: string): string[] {
  const out: string[] = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  let inQuoted = false;
  for (const raw of lines) {
    const line = raw.trim();
    if (inQuoted) {
      if (/(^|[^\\])"\s*(#.*)?$/.test(line)) inQuoted = false;
      continue;
    }
    if (!line || line.startsWith("#")) continue;
    const ok = /^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*[=:]\s*(.*)$/.exec(line);
    if (ok) {
      const v = ok[2]!;
      // A double-quoted value that doesn't close on this line runs on (same rule as parseDotenv).
      if (v.startsWith('"') && !/(^|[^\\])"\s*(#.*)?$/.test(v.slice(1))) inQuoted = true;
      continue;
    }
    const bad = /^(?:export\s+)?([^\s=:#]+)\s*=/.exec(line);
    if (bad) out.push(bad[1]!.slice(0, 40));
  }
  return [...new Set(out)];
}
