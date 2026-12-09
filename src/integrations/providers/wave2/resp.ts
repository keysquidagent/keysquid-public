import net from "node:net";
import tls from "node:tls";
import { resolvePublic } from "../../ssrf";
import { IntegrationError } from "../../types";

/**
 * Minimal Redis (RESP2) client: just enough to AUTH and run ACL commands.
 * Keysquid has no Redis driver dependency, and the handful of commands a password
 * rotation needs don't justify one. Connections are pinned to a public IP
 * (SSRF guard), TLS-verified by default, and short-lived.
 */
export type RespValue = string | number | null | RespValue[];
export class RespError extends Error {}

export type RedisTarget = { host: string; port: number; tls: boolean; ca?: string };

export function parseRedisTarget(config: Record<string, string>): RedisTarget {
  const host = (config.host ?? "").trim();
  if (!host || !/^[A-Za-z0-9.\-:\[\]]+$/.test(host)) throw new IntegrationError("Enter the Redis host name.");
  const port = Number(config.port || 6379);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new IntegrationError("Port must be 1–65535.");
  return { host: host.replace(/^\[|\]$/g, ""), port, tls: config.tls !== "off", ca: config.caCert?.trim() || undefined };
}

/** Parse one RESP value from buf at offset. Returns undefined if incomplete. */
export function parseResp(buf: Buffer, offset = 0): { value: RespValue | RespError; next: number } | undefined {
  if (offset >= buf.length) return undefined;
  const eol = buf.indexOf("\r\n", offset);
  if (eol < 0) return undefined;
  const type = String.fromCharCode(buf[offset]!);
  const line = buf.toString("utf8", offset + 1, eol);
  const after = eol + 2;
  switch (type) {
    case "+":
      return { value: line, next: after };
    case "-":
      return { value: new RespError(line), next: after };
    case ":":
      return { value: Number(line), next: after };
    case "$": {
      const len = Number(line);
      if (len < 0) return { value: null, next: after };
      if (buf.length < after + len + 2) return undefined;
      return { value: buf.toString("utf8", after, after + len), next: after + len + 2 };
    }
    case "*": {
      const n = Number(line);
      if (n < 0) return { value: null, next: after };
      const arr: RespValue[] = [];
      let pos = after;
      for (let i = 0; i < n; i++) {
        const r = parseResp(buf, pos);
        if (!r) return undefined;
        if (r.value instanceof RespError) return { value: r.value, next: r.next };
        arr.push(r.value);
        pos = r.next;
      }
      return { value: arr, next: pos };
    }
    default:
      throw new IntegrationError("Unexpected reply from Redis (is this a Redis server?).");
  }
}

export function encodeCommand(args: string[]): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`)];
  for (const a of args) {
    const b = Buffer.from(a, "utf8");
    parts.push(Buffer.from(`$${b.length}\r\n`), b, Buffer.from("\r\n"));
  }
  return Buffer.concat(parts);
}

export type RedisCommand = (...args: string[]) => Promise<RespValue>;

/** Opens a connection, authenticates, runs `fn`, always closes. */
export async function withRedis<T>(target: RedisTarget, auth: { username: string; password: string }, fn: (cmd: RedisCommand) => Promise<T>, timeoutMs = 10_000): Promise<T> {
  const ip = await resolvePublic(target.host).catch((e: Error) => {
    throw new IntegrationError(e.message);
  });
  const socket: net.Socket = target.tls
    ? tls.connect({ host: ip, port: target.port, servername: net.isIP(target.host) ? undefined : target.host, ca: target.ca, rejectUnauthorized: true })
    : net.connect({ host: ip, port: target.port });
  socket.setTimeout(timeoutMs);

  let buf = Buffer.alloc(0);
  const waiting: { resolve: (v: RespValue) => void; reject: (e: Error) => void }[] = [];
  let failed: Error | null = null;
  const failAll = (e: Error) => {
    failed ??= e;
    while (waiting.length) waiting.shift()!.reject(failed);
  };
  socket.on("data", (chunk: Buffer) => {
    buf = Buffer.concat([buf, chunk]);
    try {
      for (;;) {
        const r = parseResp(buf);
        if (!r) break;
        buf = buf.subarray(r.next);
        const w = waiting.shift();
        if (!w) continue;
        if (r.value instanceof RespError) w.reject(new IntegrationError(`Redis: ${r.value.message.slice(0, 200)}`));
        else w.resolve(r.value);
      }
    } catch (e) {
      failAll(e as Error);
      socket.destroy();
    }
  });
  socket.on("timeout", () => {
    failAll(new IntegrationError("Redis didn't answer in time.", undefined, true));
    socket.destroy();
  });
  socket.on("error", (e) => failAll(new IntegrationError(`Couldn't talk to Redis: ${e.message.slice(0, 200)}`, undefined, true)));
  socket.on("close", () => failAll(new IntegrationError("Redis closed the connection.", undefined, true)));

  await new Promise<void>((resolve, reject) => {
    socket.once(target.tls ? "secureConnect" : "connect", () => resolve());
    socket.once("error", reject);
    socket.once("timeout", () => reject(new IntegrationError("Timed out connecting to Redis.", undefined, true)));
  }).catch((e: Error) => {
    socket.destroy();
    throw e instanceof IntegrationError ? e : new IntegrationError(`Couldn't connect to Redis: ${e.message.slice(0, 200)}`, undefined, true);
  });

  const cmd: RedisCommand = (...args) =>
    new Promise<RespValue>((resolve, reject) => {
      if (failed) return reject(failed);
      waiting.push({ resolve, reject });
      socket.write(encodeCommand(args));
    });

  try {
    await cmd("AUTH", auth.username, auth.password).catch((e: Error) => {
      // Never echo anything about the credentials themselves.
      throw new IntegrationError(/WRONGPASS|invalid|NOPERM/i.test(e.message) ? "Redis rejected the username or password." : e.message);
    });
    return await fn(cmd);
  } finally {
    socket.end();
    socket.destroy();
  }
}
