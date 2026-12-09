import { readFileSync } from "node:fs";

/**
 * Is `dir` on its own mount (a volume, a persistent disk, a bind mount) rather than the container's
 * throwaway root filesystem? Reads /proc/self/mountinfo (Linux). null when that can't be told (other
 * systems), so the check never blocks where it can't see.
 */
export function persistentDir(dir: string, mountinfo?: string): boolean | null {
  let info = mountinfo;
  if (info === undefined) {
    try {
      info = readFileSync("/proc/self/mountinfo", "utf8");
    } catch {
      return null;
    }
  }
  const target = dir.replace(/\/+$/, "") || "/";
  const points = info.split("\n").map((l) => l.split(" ")[4]).filter((m): m is string => !!m).map((m) => m.replace(/\\040/g, " "));
  if (!points.length) return null;
  return points.some((m) => m !== "/" && (target === m || target.startsWith(`${m}/`)));
}
