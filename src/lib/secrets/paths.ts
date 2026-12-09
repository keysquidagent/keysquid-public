/** Folder paths, key names and access globs for the secrets manager. */

export const KEY_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/;
export const SLUG_RE = /^[a-z0-9][a-z0-9-]{0,39}$/;
const SEGMENT_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$/;

/** "/api//v2/" → "/api/v2". Throws on anything that isn't plain segments. */
export function normalizePath(p: string): string {
  const parts = String(p ?? "/").split("/").filter(Boolean);
  if (parts.length > 20) throw new Error("Folder paths can be at most 20 levels deep.");
  for (const s of parts) if (!SEGMENT_RE.test(s) || s === "." || s === "..") throw new Error(`"${s}" isn't a valid folder name (letters, digits, _ . -).`);
  return "/" + parts.join("/");
}

export function joinPath(parent: string, name: string): string {
  return normalizePath(`${parent}/${name}`);
}

export function parentOf(path: string): string {
  const parts = normalizePath(path).split("/").filter(Boolean);
  parts.pop();
  return "/" + parts.join("/");
}

/** Every ancestor including itself: "/a/b" → ["/", "/a", "/a/b"]. */
export function ancestors(path: string): string[] {
  const parts = normalizePath(path).split("/").filter(Boolean);
  return ["/", ...parts.map((_, i) => "/" + parts.slice(0, i + 1).join("/"))];
}

/**
 * Path globs for access grants: "/" (exactly root), "/api" (exactly),
 * "/api/*" (direct children), "/api/**" (the folder and everything below),
 * "/**" (everything).
 */
export function pathMatches(glob: string, path: string): boolean {
  const p = normalizePath(path);
  if (glob === "/**") return true;
  if (glob.endsWith("/**")) {
    const base = normalizePath(glob.slice(0, -3) || "/");
    return p === base || p.startsWith(base === "/" ? "/" : base + "/");
  }
  if (glob.endsWith("/*")) {
    const base = normalizePath(glob.slice(0, -2) || "/");
    return parentOf(p) === base && p !== base;
  }
  return normalizePath(glob) === p;
}

export function validateGlob(glob: string): string {
  const g = String(glob ?? "").trim() || "/**";
  const base = g.endsWith("/**") ? g.slice(0, -3) : g.endsWith("/*") ? g.slice(0, -2) : g;
  normalizePath(base || "/");
  if (/\*/.test(base)) throw new Error("Use * only at the end: /api/* or /api/**");
  return g;
}

export function envMatches(grantEnv: string, env: string): boolean {
  return grantEnv === "*" || grantEnv === env;
}

export function slugify(s: string): string {
  return s.toLowerCase().trim().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40) || "project";
}
