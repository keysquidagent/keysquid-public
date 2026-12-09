import { readFileSync } from "node:fs";
import { request as httpsRequest, type RequestOptions } from "node:https";
import type { IncomingMessage } from "node:http";

export class KubeError extends Error {
  constructor(
    readonly status: number,
    message: string,
    readonly reason?: string,
  ) {
    super(message);
    this.name = "KubeError";
  }
}

export type WatchEvent<T = unknown> = { type: "ADDED" | "MODIFIED" | "DELETED" | "BOOKMARK" | "ERROR"; object: T };

/** The slice of the Kubernetes API the operator needs. Tests replace it with an in-memory fake. */
export interface KubeApi {
  /** JSON request; resolves with the parsed body for 2xx, throws KubeError otherwise. */
  request<T = unknown>(method: string, path: string, body?: unknown, contentType?: string): Promise<T>;
  /** Stream a watch; resolves when the server closes it, rejects on transport errors. */
  watch(path: string, onEvent: (e: WatchEvent) => void, signal: AbortSignal): Promise<void>;
}

const SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount";

/**
 * In-cluster client over node:https. (Global fetch can't pin a CA per request, and the operator must trust only the
 * cluster CA for the API server.) The service-account token is re-read periodically because projected tokens rotate.
 */
export class InClusterKube implements KubeApi {
  private readonly base: URL;
  private readonly ca: Buffer;
  private tokenAt = 0;
  private token = "";

  constructor(
    private readonly saDir = SA_DIR,
    host = process.env.KUBERNETES_SERVICE_HOST,
    port = process.env.KUBERNETES_SERVICE_PORT ?? "443",
  ) {
    if (!host) throw new Error("KUBERNETES_SERVICE_HOST is not set (the operator must run in a cluster)");
    this.base = new URL(`https://${host.includes(":") ? `[${host}]` : host}:${port}`);
    this.ca = readFileSync(`${saDir}/ca.crt`);
  }

  private bearer(): string {
    if (Date.now() - this.tokenAt > 60_000) {
      this.token = readFileSync(`${this.saDir}/token`, "utf8").trim();
      this.tokenAt = Date.now();
    }
    return this.token;
  }

  private open(method: string, path: string, headers: Record<string, string>, body: string | undefined, signal?: AbortSignal, timeoutMs = 30_000): Promise<IncomingMessage> {
    const opts: RequestOptions = {
      method,
      host: this.base.hostname.replace(/^\[|\]$/g, ""),
      port: this.base.port,
      path,
      ca: this.ca,
      headers: { authorization: `Bearer ${this.bearer()}`, accept: "application/json", ...headers, ...(body !== undefined ? { "content-length": String(Buffer.byteLength(body)) } : {}) },
      signal,
      timeout: timeoutMs,
    };
    return new Promise((resolve, reject) => {
      const req = httpsRequest(opts, resolve);
      req.on("error", reject);
      req.on("timeout", () => req.destroy(new Error(`kube ${method} ${path.split("?")[0]} timed out`)));
      if (body !== undefined) req.write(body);
      req.end();
    });
  }

  async request<T>(method: string, path: string, body?: unknown, contentType = "application/json"): Promise<T> {
    const payload = body === undefined ? undefined : JSON.stringify(body);
    const res = await this.open(method, path, payload !== undefined ? { "content-type": contentType } : {}, payload);
    const chunks: Buffer[] = [];
    for await (const c of res) chunks.push(c as Buffer);
    const text = Buffer.concat(chunks).toString("utf8");
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      parsed = { message: text.slice(0, 200) };
    }
    const status = res.statusCode ?? 0;
    if (status < 200 || status >= 300) {
      const p = parsed as { message?: string; reason?: string };
      throw new KubeError(status, p.message ?? `kubernetes API returned ${status}`, p.reason);
    }
    return parsed as T;
  }

  async watch(path: string, onEvent: (e: WatchEvent) => void, signal: AbortSignal): Promise<void> {
    // No socket timeout: the server ends the watch itself (timeoutSeconds in the query).
    const res = await this.open("GET", path, {}, undefined, signal, 0);
    if ((res.statusCode ?? 0) !== 200) {
      const chunks: Buffer[] = [];
      for await (const c of res) chunks.push(c as Buffer);
      let msg = `watch returned ${res.statusCode}`;
      try {
        msg = (JSON.parse(Buffer.concat(chunks).toString("utf8")) as { message?: string }).message ?? msg;
      } catch {
        /* keep default */
      }
      throw new KubeError(res.statusCode ?? 0, msg);
    }
    await readLines(res, (line) => onEvent(JSON.parse(line) as WatchEvent));
  }
}

/** Split a byte stream into JSON lines (watch events can span chunks). */
export async function readLines(stream: AsyncIterable<Buffer | string>, onLine: (line: string) => void): Promise<void> {
  let buf = "";
  for await (const chunk of stream) {
    buf += typeof chunk === "string" ? chunk : chunk.toString("utf8");
    let i: number;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i).trim();
      buf = buf.slice(i + 1);
      if (line) onLine(line);
    }
    if (buf.length > 16 * 1024 * 1024) throw new Error("watch event too large");
  }
  if (buf.trim()) onLine(buf.trim());
}
