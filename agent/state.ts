import { existsSync, readFileSync, renameSync, writeFileSync, chmodSync } from "node:fs";

/**
 * Small persistent state next to the agent's key (default /data/state.json):
 * the workspace it was paired with, single-use approvals it already used, and
 * the newest approval time it has seen per row. Written atomically.
 *
 * Deleting this file weakens replay protection until the agent sees fresh
 * approvals again; it never grants anything by itself.
 */
type Shape = { v: 1; workspaceId?: string; used: Record<string, number>; highWater: Record<string, number> };

export type AgentState = {
  workspaceId(): string | undefined;
  pinWorkspace(id: string): void;
  /** True the first time `key` is used (within `ttlMs`), false after. */
  useOnce(key: string, now: number, ttlMs: number): boolean;
  highWater(rowKey: string): number | undefined;
  setHighWater(rowKey: string, iat: number): void;
  /** Keys with a high-water mark starting with `prefix` (used for remembered revocations). */
  keysWith(prefix: string): string[];
};

export function fileState(path: string): AgentState {
  let s: Shape = { v: 1, used: {}, highWater: {} };
  if (existsSync(path)) {
    try {
      const raw = JSON.parse(readFileSync(path, "utf8")) as Shape;
      if (raw && raw.v === 1) s = { v: 1, workspaceId: raw.workspaceId, used: raw.used ?? {}, highWater: raw.highWater ?? {} };
    } catch {
      throw new Error(`${path} is corrupt. Fix or remove it (removing it weakens replay protection until new approvals arrive).`);
    }
  }
  const save = () => {
    const tmp = `${path}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(s), { mode: 0o600 });
    chmodSync(tmp, 0o600);
    renameSync(tmp, path);
  };
  return {
    workspaceId: () => s.workspaceId,
    pinWorkspace(id) {
      if (s.workspaceId && s.workspaceId !== id) throw new Error(`This agent was paired with workspace ${s.workspaceId}, but the control plane now says ${id}. Refusing to start.`);
      if (!s.workspaceId) {
        s.workspaceId = id;
        save();
      }
    },
    useOnce(key, now, ttlMs) {
      for (const [k, at] of Object.entries(s.used)) if (now - at > ttlMs) delete s.used[k];
      if (s.used[key] !== undefined) return false;
      s.used[key] = now;
      save();
      return true;
    },
    highWater: (k) => s.highWater[k],
    setHighWater(k, iat) {
      s.highWater[k] = iat;
      save();
    },
    keysWith: (prefix) => Object.keys(s.highWater).filter((k) => k.startsWith(prefix)),
  };
}

export function memoryState(): AgentState {
  const used = new Map<string, number>();
  const hw = new Map<string, number>();
  let ws: string | undefined;
  return {
    workspaceId: () => ws,
    pinWorkspace(id) {
      if (ws && ws !== id) throw new Error("workspace changed");
      ws = id;
    },
    useOnce(key, now, ttlMs) {
      for (const [k, at] of used) if (now - at > ttlMs) used.delete(k);
      if (used.has(key)) return false;
      used.set(key, now);
      return true;
    },
    highWater: (k) => hw.get(k),
    setHighWater: (k, iat) => void hw.set(k, iat),
    keysWith: (prefix) => [...hw.keys()].filter((k) => k.startsWith(prefix)),
  };
}
