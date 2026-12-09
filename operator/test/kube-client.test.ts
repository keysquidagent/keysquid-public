import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { InClusterKube, KubeError, type WatchEvent } from "../src/kube.js";

let hasOpenssl = true;
try {
  execFileSync("openssl", ["version"], { stdio: "ignore" });
} catch {
  hasOpenssl = false;
}

describe.skipIf(!hasOpenssl)("InClusterKube", () => {
  let dir: string;
  let server: Server;
  let port: number;
  const seen: { method: string; url: string; auth: string; body: string; ct: string }[] = [];

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "keysquid-kube-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(dir, "key.pem"), "-out", join(dir, "ca.crt"), "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"], { stdio: "ignore" });
    writeFileSync(join(dir, "token"), "sa-token\n");
    const { readFileSync } = await import("node:fs");
    server = createServer({ key: readFileSync(join(dir, "key.pem")), cert: readFileSync(join(dir, "ca.crt")) }, (req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        seen.push({ method: req.method!, url: req.url!, auth: String(req.headers.authorization), body, ct: String(req.headers["content-type"] ?? "") });
        if (req.url!.includes("watch=true")) {
          res.writeHead(200, { "content-type": "application/json" });
          res.write('{"type":"ADDED","object":{"metadata":{"name":"a"}}}\n{"type":"MOD');
          setTimeout(() => res.end('IFIED","object":{"metadata":{"name":"a"}}}\n'), 10);
          return;
        }
        if (req.url!.endsWith("/missing")) return void res.writeHead(404, { "content-type": "application/json" }).end('{"kind":"Status","message":"secrets \\"missing\\" not found","reason":"NotFound"}');
        res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}');
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    port = (server.address() as AddressInfo).port;
  });
  afterAll(() => server?.close());

  it("sends the SA token over TLS pinned to the cluster CA", async () => {
    const k = new InClusterKube(dir, "127.0.0.1", String(port));
    expect(await k.request("PATCH", "/x", { a: 1 }, "application/merge-patch+json")).toEqual({ ok: true });
    expect(seen.at(-1)).toMatchObject({ method: "PATCH", auth: "Bearer sa-token", body: '{"a":1}', ct: "application/merge-patch+json" });
  });

  it("maps API errors to KubeError", async () => {
    const k = new InClusterKube(dir, "127.0.0.1", String(port));
    const e = await k.request("GET", "/missing").catch((x: unknown) => x);
    expect(e).toBeInstanceOf(KubeError);
    expect(e).toMatchObject({ status: 404, reason: "NotFound" });
  });

  it("streams watch events", async () => {
    const k = new InClusterKube(dir, "127.0.0.1", String(port));
    const events: WatchEvent[] = [];
    await k.watch("/w?watch=true", (e) => events.push(e), new AbortController().signal);
    expect(events.map((e) => e.type)).toEqual(["ADDED", "MODIFIED"]);
  });

  it("rejects a server whose certificate isn't signed by the cluster CA", async () => {
    const other = mkdtempSync(join(tmpdir(), "keysquid-kube-"));
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", join(other, "k.pem"), "-out", join(other, "ca.crt"), "-days", "1", "-subj", "/CN=other"], { stdio: "ignore" });
    writeFileSync(join(other, "token"), "t");
    const k = new InClusterKube(other, "127.0.0.1", String(port));
    await expect(k.request("GET", "/x")).rejects.toThrow(/certificate|self.signed/i);
  });
});
