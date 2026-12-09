import { readFileSync } from "node:fs";
import { createServer, type TLSSocket } from "node:tls";
import { kmip } from "../src/lib/kms";
import { openKmsKey } from "../src/engine/kms";
import type { EngineDeps } from "../src/engine/deps";
import type { KmsKeyRow } from "../src/engine/store";

/**
 * KMIP (beta) over mutual TLS, backed by the workspace's AES-256 KMS keys.
 * Off unless KEYSQUID_KMIP_PORT, KEYSQUID_KMIP_TLS_CERT, KEYSQUID_KMIP_TLS_KEY and
 * KEYSQUID_KMIP_CLIENT_CA are all set. Clients must present a certificate issued
 * by KEYSQUID_KMIP_CLIENT_CA. Only keys named in KEYSQUID_KMIP_KEYS ("*" for every
 * AES key) are visible. Keys are created, rotated and destroyed in Keysquid, not
 * over KMIP; Get (export) is refused unless KEYSQUID_KMIP_EXPORT=1.
 *
 * KMIP is an Enterprise feature: the agent asks the control plane before
 * serving each connection (and refuses if it can't tell).
 */
export function kmipStore(o: { deps: EngineDeps; workspaceId: string; allowedKeys: string[] | "*"; exportable: boolean }): kmip.KmipKeyStore {
  const d = o.deps;
  const visible = (k: KmsKeyRow | null): k is KmsKeyRow =>
    !!k && k.workspaceId === o.workspaceId && k.algorithm === "aes-256-gcm" && k.usage === "encrypt-decrypt" && (o.allowedKeys === "*" || o.allowedKeys.includes(k.name));
  const toObject = (k: KmsKeyRow): kmip.KmipManagedObject => {
    const ref = openKmsKey(d, k, o.workspaceId).ref();
    const created = new Date(k.createdAt);
    return {
      uniqueIdentifier: k.id,
      objectType: kmip.ObjectType.SymmetricKey,
      cryptographicAlgorithm: kmip.CryptographicAlgorithm.AES,
      cryptographicLength: 256,
      cryptographicUsageMask: kmip.UsageMask.Encrypt | kmip.UsageMask.Decrypt | (o.exportable ? kmip.UsageMask.Export : 0),
      material: new Uint8Array(Buffer.from(ref.material, "base64")),
      state: k.enabled ? kmip.State.Active : kmip.State.Deactivated,
      names: [k.name],
      initialDate: created,
      activationDate: created,
      lastChangeDate: created,
    };
  };
  const refuse = async () => {
    throw new Error("KMS keys are managed in Keysquid");
  };
  return {
    create: refuse,
    update: refuse,
    async get(id) {
      const k = await d.store.getKmsKey(id);
      return visible(k) ? toObject(k) : null;
    },
    async locate(f) {
      const names = f.name ? [f.name] : o.allowedKeys === "*" ? [] : o.allowedKeys;
      const out: string[] = [];
      for (const n of names.slice(0, 100)) {
        const k = await d.store.findKmsKey(n);
        if (visible(k) && (f.state === undefined || f.state === (k.enabled ? kmip.State.Active : kmip.State.Deactivated))) out.push(k.id);
      }
      return out;
    },
  };
}

const READ_OPS: number[] = [kmip.Operation.Locate, kmip.Operation.Get, kmip.Operation.Query, kmip.Operation.DiscoverVersions, kmip.Operation.Encrypt, kmip.Operation.Decrypt];

export function startKmip(o: {
  deps: EngineDeps;
  workspaceId: string;
  port: number;
  host: string;
  cert: string;
  key: string;
  clientCa: string;
  allowedKeys: string[] | "*";
  exportable: boolean;
  /** Plan check (control plane). */
  allowed(): Promise<boolean>;
  log: (msg: string, extra?: Record<string, unknown>) => void;
}) {
  const server = new kmip.KmipServer({
    store: kmipStore(o),
    vendorIdentification: "Keysquid agent",
    requireExportBit: true,
    authorize: (ctx, op) => {
      const ok = READ_OPS.includes(op);
      if (!ok) o.log("kmip refused operation", { client: ctx.identity, op });
      return ok;
    },
  });
  let plan: { at: number; ok: boolean } = { at: 0, ok: false };
  const planOk = async () => {
    if (Date.now() - plan.at < 5 * 60_000) return plan.ok;
    plan = { at: Date.now(), ok: await o.allowed().catch(() => false) };
    return plan.ok;
  };
  const tls = createServer({ cert: readFileSync(o.cert), key: readFileSync(o.key), ca: readFileSync(o.clientCa), requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.2" }, async (sock: TLSSocket) => {
    const peer = sock.getPeerCertificate();
    const identity = String(peer?.subject?.CN ?? peer?.fingerprint256 ?? "unknown");
    if (!(await planOk())) {
      o.log("kmip connection refused: KMIP is part of the Enterprise plan", { client: identity });
      return sock.destroy();
    }
    let buf = Buffer.alloc(0);
    let busy = Promise.resolve();
    sock.setTimeout(120_000, () => sock.destroy());
    sock.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 1024 * 1024) return sock.destroy();
      for (;;) {
        const len = kmip.ttlvMessageLength(buf);
        if (len === undefined || buf.length < len) break;
        const msg = new Uint8Array(buf.subarray(0, len));
        buf = buf.subarray(len);
        busy = busy.then(async () => {
          const out = await server.handle(msg, { identity });
          if (!sock.destroyed) sock.write(Buffer.from(out));
        });
      }
    });
    sock.on("error", () => sock.destroy());
  });
  tls.listen(o.port, o.host);
  o.log(`KMIP (beta) listening on ${o.host}:${o.port}`, { keys: o.allowedKeys === "*" ? "*" : o.allowedKeys.length, export: o.exportable });
  return tls;
}
