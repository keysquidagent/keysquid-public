import { join } from "node:path";
import type { Server as NetServer } from "node:net";
import type { EngineDeps } from "../../src/engine/deps";
import type { PamKind, PamStore } from "../../src/engine/pam-types";
import { PamCore, type Log } from "./runtime";
import { PamSessions } from "./sessions";
import { loadOrCreateHostKey, loadOrCreateTls } from "./keys";
import { startSshListener } from "./ssh";
import { startPgListener } from "./pg";
import { startMysqlListener } from "./mysql";

/**
 * Privileged access in the agent. Off unless a listener port is set.
 *
 *   KEYSQUID_PAM_SSH_PORT     SSH listener (e.g. 2222)
 *   KEYSQUID_PAM_PG_PORT      Postgres listener (e.g. 15432)
 *   KEYSQUID_PAM_MYSQL_PORT   MySQL listener (e.g. 13306)
 *   KEYSQUID_PAM_HOST         bind address (default 127.0.0.1)
 *   KEYSQUID_PAM_PUBLIC_HOST  host name users connect to (shown in the dashboard; default the bind address)
 *   KEYSQUID_PAM_IDLE_MINUTES idle timeout per connection (default 15; 0 = off)
 *   KEYSQUID_PAM_RETENTION_DAYS  delete recordings older than this (default 30)
 *   KEYSQUID_PAM_SSH_HOST_KEY    SSH host key file (default <data>/pam-ssh-host-key, generated)
 *   KEYSQUID_PAM_TLS_CERT / KEYSQUID_PAM_TLS_KEY  TLS for the database listeners (default self-signed, generated)
 */
export type PamEnv = Partial<Record<"KEYSQUID_PAM_SSH_PORT" | "KEYSQUID_PAM_PG_PORT" | "KEYSQUID_PAM_MYSQL_PORT" | "KEYSQUID_PAM_HOST" | "KEYSQUID_PAM_PUBLIC_HOST" | "KEYSQUID_PAM_IDLE_MINUTES" | "KEYSQUID_PAM_RETENTION_DAYS" | "KEYSQUID_PAM_SSH_HOST_KEY" | "KEYSQUID_PAM_TLS_CERT" | "KEYSQUID_PAM_TLS_KEY", string>>;

export type PamHandle = { core: PamCore; close(): Promise<void>; sshFingerprint?: string; ports: Partial<Record<PamKind, number>> };

export function pamEnabled(env: PamEnv): boolean {
  return !!(env.KEYSQUID_PAM_SSH_PORT || env.KEYSQUID_PAM_PG_PORT || env.KEYSQUID_PAM_MYSQL_PORT);
}

/**
 * Sets `deps.pam` (so dashboard jobs can mint sessions) and starts the
 * listeners that are configured. With no port set, PAM jobs are refused.
 */
export async function startPam(o: { deps: EngineDeps; store: PamStore; dataDir: string | null; workspaceId: string; agentPrivateKey: string; env: PamEnv; log: Log; now?: () => number }): Promise<PamHandle> {
  const env = o.env;
  const sessions = new PamSessions(o.dataDir ? join(o.dataDir, "pam-sessions.json") : null, o.now);
  const idle = Number(env.KEYSQUID_PAM_IDLE_MINUTES ?? 15);
  const core = new PamCore(o.deps, o.store, sessions, o.workspaceId, o.log, o.agentPrivateKey, Number.isFinite(idle) && idle > 0 ? idle * 60_000 : 0);
  o.deps.pam = { store: o.store, runtime: core.runtime() };
  const bind = env.KEYSQUID_PAM_HOST || "127.0.0.1";
  const publicHost = env.KEYSQUID_PAM_PUBLIC_HOST || bind;
  const servers: { close(cb: () => void): void }[] = [];
  const ports: Partial<Record<PamKind, number>> = {};
  const port = (v: string | undefined) => {
    if (v === undefined || v === "") return null;
    const n = Number(v);
    if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error(`invalid PAM port ${v}`);
    return n;
  };
  let sshFingerprint: string | undefined;
  const dir = o.dataDir ?? process.cwd();

  const sshPort = port(env.KEYSQUID_PAM_SSH_PORT);
  if (sshPort !== null) {
    const hk = loadOrCreateHostKey(dir, env.KEYSQUID_PAM_SSH_HOST_KEY);
    sshFingerprint = hk.fingerprint;
    const s = await startSshListener(core, { host: bind, port: sshPort, hostKey: hk.key });
    const actual = (s.address() as { port: number }).port;
    ports.ssh = actual;
    core.listeners.set("ssh", { host: publicHost, port: actual });
    servers.push(s);
    o.log(`PAM ssh listening on ${bind}:${actual}`, { hostKey: hk.fingerprint });
  }
  const pgPort = port(env.KEYSQUID_PAM_PG_PORT);
  const myPort = port(env.KEYSQUID_PAM_MYSQL_PORT);
  if (pgPort !== null || myPort !== null) {
    const tlsMat = await loadOrCreateTls(dir, [publicHost, bind], { cert: env.KEYSQUID_PAM_TLS_CERT, key: env.KEYSQUID_PAM_TLS_KEY });
    if (pgPort !== null) {
      const s = await startPgListener(core, { host: bind, port: pgPort, tls: tlsMat });
      const actual = (s.address() as { port: number }).port;
      ports.postgres = actual;
      core.listeners.set("postgres", { host: publicHost, port: actual });
      servers.push(s as NetServer);
      o.log(`PAM postgres listening on ${bind}:${actual} (TLS required)`);
    }
    if (myPort !== null) {
      const s = await startMysqlListener(core, { host: bind, port: myPort, tls: tlsMat });
      const actual = (s.address() as { port: number }).port;
      ports.mysql = actual;
      core.listeners.set("mysql", { host: publicHost, port: actual });
      servers.push(s as NetServer);
      o.log(`PAM mysql listening on ${bind}:${actual} (TLS required)`);
    }
  }
  if (bind !== "127.0.0.1" && bind !== "::1") o.log("PAM listeners are reachable on your network. Put them behind your VPN or bastion; sessions still need a one-time credential from Keysquid.");

  // Expiry sweep (every 15 s) and recording retention (every 6 h).
  let busy = false;
  const sweep = setInterval(() => {
    if (busy) return;
    busy = true;
    void core
      .sweep()
      .then((n) => (n ? o.log("PAM sessions expired", { n }) : undefined))
      .catch((e) => o.log(`PAM sweep: ${(e as Error).message}`))
      .finally(() => (busy = false));
  }, 15_000);
  sweep.unref?.();
  const days = Math.max(1, Number(env.KEYSQUID_PAM_RETENTION_DAYS ?? 30) || 30);
  const retain = async () => {
    try {
      const n = await o.store.purgeRecordings(new Date(Date.now() - days * 86400_000));
      if (n) o.log("PAM recordings deleted (retention)", { chunks: n, days });
    } catch (e) {
      o.log(`PAM retention: ${(e as Error).message}`);
    }
  };
  const retention = setInterval(() => void retain(), 6 * 3600_000);
  retention.unref?.();
  void retain();

  return {
    core,
    ports,
    sshFingerprint,
    async close() {
      clearInterval(sweep);
      clearInterval(retention);
      for (const [id] of core.conns) await core.end(id, "agent shutting down").catch(() => {});
      await Promise.all(servers.map((s) => new Promise<void>((r) => s.close(() => r()))));
    },
  };
}
