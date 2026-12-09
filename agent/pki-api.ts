import { createHash, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { promises as dns } from "node:dns";
import type { IncomingMessage, ServerResponse } from "node:http";
import {
  AcmeServer,
  MemoryAcmeStorage,
  PolicyError,
  decodeOcspGetRequest,
  estCaCerts,
  estSimpleEnroll,
  scepDecodeGetMessage,
  scepGetCaCaps,
  scepGetCaCert,
  scepPkiOperation,
  type AcmeStorage,
  type KeyAlgorithm,
  type SubjectAltNames,
} from "../src/lib/pki";
import type { AcmeAccount, AcmeAuthorization, AcmeCertificate, AcmeChallenge, AcmeOrder } from "../src/lib/pki/acme/types";
import type { HttpResponse } from "../src/lib/pki/http";
import { KmsError } from "../src/lib/kms";
import { caMaterial, issueFromTemplate, ocspRespond, openTemplate, publishCrl, signSsh, X509_KEY_ALGORITHMS } from "../src/engine/pki";
import { kmsOperation, type KmsOp } from "../src/engine/kms";
import type { EngineDeps } from "../src/engine/deps";
import type { AcmeKind, CaRow, EngineStore, GrantRow, IdentityRow } from "../src/engine/store";
import { HttpError } from "./http-error";

/**
 * Certificates, SSH certificates and KMS keys from the agent's local API. All
 * of these need a private key that only the agent holds, so they're served
 * here, inside your network, never by Keysquid's servers.
 *
 * Machine identities (Bearer access token from /v1/auth/…/login):
 *   POST /v1/pki/certificates             { project, caName|caId, template, csr | generateKey, commonName, sans, ttlDays }
 *   POST /v1/ssh/sign                     { project, caName|caId, publicKey, principals, certType, ttlSeconds, keyId }
 *   POST /v1/kms/keys/<name>/encrypt      { plaintext (base64), aad? }            (read)
 *   POST /v1/kms/keys/<name>/decrypt      { ciphertext, aad? }                    (write)
 *   POST /v1/kms/keys/<name>/sign         { data (base64), algorithm?, version? } (write)
 *   POST /v1/kms/keys/<name>/verify       { data, signature, algorithm?, version? } (read)
 *   POST /v1/kms/keys/<name>/mac          { data, mac? }                          (write)
 *   GET  /v1/kms/keys/<name>/public-key                                           (read)
 * An identity needs a grant on the CA's / key's project (any environment and
 * path; "write" to issue, sign or decrypt).
 *
 * Public (protocols with their own authentication, or none needed):
 *   GET  /v1/pki/ca/<caId>                   CA certificate + chain (PEM) / SSH CA public key
 *   POST /v1/pki/ocsp/<caId>, GET /v1/pki/ocsp/<caId>/<base64 request>
 *   /v1/pki/acme/<caId>/directory …          ACME (RFC 8555) when the CA enables it
 *   /v1/pki/est/<caId>/cacerts|simpleenroll|simplereenroll|csrattrs   EST (HTTP basic: identity client id + secret)
 *     (also at /.well-known/est/<caId>/…)
 *   /v1/pki/scep/<caId>?operation=…          SCEP (challenge password set on the CA)
 */

export const PKI_PATH = /^\/(v1\/(pki|ssh|kms)\/|\.well-known\/est\/)/;

type Identity = { identity: IdentityRow; grants: GrantRow[] };

export type PkiApiOptions = {
  /** Public base URL of this agent's API (for ACME directory URLs). Defaults to the request's Host. */
  publicUrl?: string;
  /** ACME http-01 / dns-01 checks (tests replace them). */
  acmeValidators?: { http01(identifier: string, token: string): Promise<string>; dns01(name: string): Promise<string[]> };
};

export function pkiApi(o: {
  deps: EngineDeps;
  workspaceId: string;
  log: (msg: string, extra?: Record<string, unknown>) => void;
  now: () => number;
  authenticate(req: IncomingMessage, ip: string): Promise<Identity>;
  basicAuth(req: IncomingMessage, ip: string): Promise<Identity>;
  limited(key: string, max: number, windowMs: number): boolean;
} & PkiApiOptions) {
  const d = o.deps;
  const caCache = new Map<string, { at: number; row: CaRow | null }>();
  const acmeServers = new Map<string, { key: string; server: AcmeServer }>();
  const nonces = new MemoryAcmeStorage();

  async function ca(id: string, fresh = false) {
    if (!/^[0-9a-f-]{36}$/i.test(id)) throw new HttpError(404, "CA not found");
    const c = caCache.get(id);
    let row = c && !fresh && o.now() - c.at < 30_000 ? c.row : null;
    if (!row || fresh) {
      row = await d.store.getCa(id);
      caCache.set(id, { at: o.now(), row });
      if (caCache.size > 1000) caCache.clear();
    }
    if (!row || row.workspaceId !== o.workspaceId || row.status !== "active") throw new HttpError(404, "CA not found");
    return row;
  }

  /** Grant on a PKI / SSH / KMS project: any environment and path counts; "write" to issue, sign or decrypt. */
  const canTool = (v: Identity, projectId: string | null, perm: "read" | "write") =>
    !!projectId && v.grants.some((g) => g.identityId === v.identity.id && g.projectId === projectId && (perm === "read" || g.permission === "write"));

  async function caFromBody(b: Record<string, unknown>, kind: "x509" | "ssh") {
    let row: CaRow | null = null;
    if (typeof b.caId === "string" && b.caId) row = await d.store.getCa(b.caId);
    else {
      const project = await d.store.getProject(String(b.project ?? ""));
      if (!project || project.workspaceId !== o.workspaceId) throw new HttpError(404, "project not found");
      row = await d.store.findCa(project.id, String(b.caName ?? b.ca ?? ""));
    }
    if (!row || row.workspaceId !== o.workspaceId || row.kind !== kind) throw new HttpError(404, `${kind === "ssh" ? "SSH CA" : "CA"} not found`);
    if (row.status !== "active") throw new HttpError(409, `CA “${row.name}” isn't active`);
    return row;
  }

  async function readRaw(req: IncomingMessage, max = 1024 * 1024): Promise<Buffer> {
    let size = 0;
    const chunks: Buffer[] = [];
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > max) throw new HttpError(413, "request too large");
      chunks.push(c as Buffer);
    }
    return Buffer.concat(chunks);
  }
  async function json(req: IncomingMessage): Promise<Record<string, unknown>> {
    try {
      const v = JSON.parse((await readRaw(req, 256 * 1024)).toString("utf8") || "{}");
      if (!v || typeof v !== "object" || Array.isArray(v)) throw new Error();
      return v as Record<string, unknown>;
    } catch (e) {
      if (e instanceof HttpError) throw e;
      throw new HttpError(400, "body must be a JSON object");
    }
  }
  const sendJson = (res: ServerResponse, status: number, data: unknown) => res.writeHead(status, { "content-type": "application/json", "cache-control": "no-store" }).end(JSON.stringify(data));
  const sendHttp = (res: ServerResponse, r: HttpResponse) =>
    res.writeHead(r.status, { "cache-control": "no-store", ...r.headers }).end(typeof r.body === "string" || r.body instanceof Uint8Array ? Buffer.from(r.body as Uint8Array) : JSON.stringify(r.body));

  function sansOf(v: unknown): SubjectAltNames | undefined {
    if (v === undefined || v === null) return undefined;
    if (Array.isArray(v)) {
      const out = { dns: [] as string[], ip: [] as string[], email: [] as string[], uri: [] as string[] };
      for (const x of v.slice(0, 100)) {
        const s = String(x).trim();
        if (isIP(s)) out.ip.push(s);
        else if (s.includes("://")) out.uri.push(s);
        else if (s.includes("@")) out.email.push(s);
        else out.dns.push(s);
      }
      return out;
    }
    if (typeof v === "object") {
      const o2 = v as Record<string, unknown>;
      const arr = (k: string) => (Array.isArray(o2[k]) ? (o2[k] as unknown[]).slice(0, 100).map(String) : []);
      return { dns: arr("dns"), ip: arr("ip"), email: arr("email"), uri: arr("uri") };
    }
    throw new HttpError(400, "sans must be a list of names");
  }

  // ── ACME ──
  function acmeFor(row: CaRow, baseUrl: string): AcmeServer {
    const key = `${baseUrl}|${row.config.acmeTemplate ?? ""}|${row.config.acmeEab ?? ""}`;
    const cached = acmeServers.get(row.id);
    if (cached && cached.key === key) return cached.server;
    const server = new AcmeServer({
      baseUrl,
      storage: storeAcmeStorage(d.store, row.id, nonces, d.versionAuth?.mac),
      validators: o.acmeValidators ?? {
        http01: async (identifier, token) => {
          const r = await fetch(`http://${identifier}/.well-known/acme-challenge/${encodeURIComponent(token)}`, { redirect: "follow", signal: AbortSignal.timeout(10_000) });
          return (await r.text()).slice(0, 4096);
        },
        dns01: async (name) => (await dns.resolveTxt(name)).map((r) => r.join("")),
      },
      issue: async ({ csrPem, account }) => {
        const fresh = await ca(row.id, true);
        const tpl = await d.store.getCertTemplate(fresh.id, String(fresh.config.acmeTemplate ?? ""));
        const r = await issueFromTemplate(d, o.workspaceId, fresh, tpl, { csr: csrPem, requestedBy: `acme:${account.id}` });
        o.log("acme certificate issued", { ca: fresh.name, account: account.id });
        return { certPem: r.certPem, chainPem: r.chainPem, serialHex: r.serialHex };
      },
      onRevoke: async (cert, reason) => {
        const fresh = await ca(row.id, true);
        await d.store.revokeCertificate(fresh.id, cert.serialHex, reason);
        await publishCrl(d, o.workspaceId, fresh).catch((e) => o.log("CRL refresh failed", { ca: fresh.id, error: (e as Error).message.slice(0, 200) }));
      },
      authorizeIdentifiers: async (_account, identifiers) => {
        const fresh = await ca(row.id, true);
        const tpl = await d.store.getCertTemplate(fresh.id, String(fresh.config.acmeTemplate ?? ""));
        // Refuse early (before any challenge) what the template wouldn't sign anyway.
        const policy = openTemplate(d, o.workspaceId, fresh, tpl);
        const { dnsNameAllowed } = await import("../src/lib/pki/template");
        for (const i of identifiers) {
          if (i.type === "dns" && !dnsNameAllowed(i.value, policy.template)) return `${i.value} isn't allowed by this CA's ACME template`;
          if (i.type === "ip" && !policy.template.allowIpSans) return "IP identifiers aren't allowed by this CA's ACME template";
        }
      },
      allowIpIdentifiers: row.config.acmeAllowIp === "true",
    });
    acmeServers.set(row.id, { key, server });
    return server;
  }

  return async function handle(req: IncomingMessage, res: ServerResponse, url: URL, method: string, ip: string) {
    try {
      // ── Machine identities ──
      if (url.pathname === "/v1/pki/certificates") {
        if (method !== "POST") throw new HttpError(405, "method not allowed");
        const v = await o.authenticate(req, ip);
        const b = await json(req);
        const row = await caFromBody(b, "x509");
        if (!canTool(v, row.projectId, "write")) throw new HttpError(403, `no write access to the project of CA “${row.name}”`);
        if (o.limited(`issue:${v.identity.id}`, 120, 60_000)) throw new HttpError(429, "too many certificates");
        const tpl = await d.store.getCertTemplate(row.id, String(b.template ?? ""));
        if (!tpl) throw new HttpError(404, "template not found");
        const gen = b.generateKey === true ? "EC-P256" : typeof b.generateKey === "string" ? b.generateKey : undefined;
        if (gen && !X509_KEY_ALGORITHMS.includes(gen as KeyAlgorithm)) throw new HttpError(400, `generateKey must be one of ${X509_KEY_ALGORITHMS.join(", ")}`);
        if (!!gen === (typeof b.csr === "string" && !!b.csr)) throw new HttpError(400, "send exactly one of csr or generateKey");
        const r = await issueFromTemplate(d, o.workspaceId, row, tpl, {
          csr: typeof b.csr === "string" ? b.csr.slice(0, 32 * 1024) : undefined,
          generateKey: gen as KeyAlgorithm | undefined,
          commonName: typeof b.commonName === "string" ? b.commonName : undefined,
          sans: sansOf(b.sans),
          ttlDays: b.ttlDays === undefined ? undefined : Number(b.ttlDays),
          requestedBy: `identity:${v.identity.name}`,
        });
        o.log("certificate issued", { identity: v.identity.name, ca: row.name, template: tpl.name, serial: r.serialHex });
        return sendJson(res, 201, { certificate: r.certPem, chain: r.chainPem, serial: r.serialHex, notBefore: r.notBefore.toISOString(), notAfter: r.notAfter.toISOString(), ...(r.keyPem ? { privateKey: r.keyPem } : {}) });
      }

      if (url.pathname === "/v1/ssh/sign") {
        if (method !== "POST") throw new HttpError(405, "method not allowed");
        const v = await o.authenticate(req, ip);
        const b = await json(req);
        const row = await caFromBody(b, "ssh");
        if (!canTool(v, row.projectId, "write")) throw new HttpError(403, `no write access to the project of SSH CA “${row.name}”`);
        if (o.limited(`ssh:${v.identity.id}`, 120, 60_000)) throw new HttpError(429, "too many certificates");
        const principals = Array.isArray(b.principals) ? b.principals.map(String) : typeof b.principals === "string" ? b.principals.split(",") : [];
        const r = await signSsh(d, o.workspaceId, row, {
          publicKey: String(b.publicKey ?? ""),
          principals,
          certType: typeof b.certType === "string" ? b.certType : undefined,
          ttlSeconds: b.ttlSeconds === undefined ? undefined : Number(b.ttlSeconds),
          keyId: typeof b.keyId === "string" ? b.keyId : undefined,
          requestedBy: `identity:${v.identity.name}`,
        });
        o.log("ssh certificate signed", { identity: v.identity.name, ca: row.name, serial: r.serial, principals: r.principals });
        return sendJson(res, 201, r);
      }

      const kmsM = /^\/v1\/kms\/keys\/([A-Za-z0-9_.-]{1,100})\/(encrypt|decrypt|sign|verify|mac|public-key)$/.exec(url.pathname);
      if (kmsM) {
        const op = kmsM[2] as KmsOp;
        if ((op === "public-key" && method !== "GET") || (op !== "public-key" && method !== "POST")) throw new HttpError(405, "method not allowed");
        const v = await o.authenticate(req, ip);
        const key = await d.store.findKmsKey(kmsM[1]!);
        if (!key || key.workspaceId !== o.workspaceId) throw new HttpError(404, "key not found");
        const perm = op === "decrypt" || op === "sign" || op === "mac" ? "write" : "read";
        if (!canTool(v, key.projectId, perm)) throw new HttpError(403, `no ${perm} access to key “${key.name}”`);
        if (o.limited(`kms:${v.identity.id}`, 3000, 60_000)) throw new HttpError(429, "rate limit exceeded");
        const b = method === "POST" ? await json(req) : Object.fromEntries(url.searchParams);
        const out = kmsOperation(d, o.workspaceId, key, op, b);
        if (op === "decrypt" || op === "sign") void d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: `kms.${op}`, targetType: "kms_key", targetId: key.id, meta: { identity: v.identity.name, ip } }).catch(() => {});
        return sendJson(res, 200, out);
      }

      // ── Public ──
      if (o.limited(`pki-public:${ip}`, 1200, 60_000)) throw new HttpError(429, "rate limit exceeded");
      const m = /^\/v1\/(pki|ssh)\/(ca|ocsp|acme|est|scep)\/([0-9a-f-]{36})(\/.*)?$/.exec(url.pathname) ?? /^\/\.well-known\/(est)\/([0-9a-f-]{36})(\/.*)?$/.exec(url.pathname)?.reduce<string[]>((a, x, i) => (i === 0 ? [x, "pki", "est"] : [...a, x]), []);
      if (!m) throw new HttpError(404, "not found");
      const [, , kind, caId, rest = ""] = m as unknown as [string, string, string, string, string | undefined];
      const row = await ca(caId!);

      if (kind === "ca" && rest === "" && method === "GET") {
        if (row.kind === "ssh") return sendJson(res, 200, { publicKey: row.publicKey, type: row.type });
        return sendJson(res, 200, { certificate: row.certificate, chain: row.chain ?? "" });
      }
      if (kind === "ca" && rest === "/public-key" && method === "GET" && row.kind === "ssh") {
        return res.writeHead(200, { "content-type": "text/plain; charset=utf-8" }).end(`${row.publicKey}\n`);
      }
      if (row.kind !== "x509") throw new HttpError(404, "not found");

      if (kind === "ocsp") {
        let der: Uint8Array;
        if (method === "POST" && rest === "") der = await readRaw(req, 64 * 1024);
        else if (method === "GET" && rest.length > 1) der = decodeOcspGetRequest(rest.slice(1));
        else throw new HttpError(405, "method not allowed");
        const out = await ocspRespond(d, o.workspaceId, row, der);
        return res.writeHead(200, { "content-type": "application/ocsp-response", "cache-control": "max-age=300" }).end(Buffer.from(out));
      }

      if (kind === "acme") {
        if (row.config.acme !== "true") throw new HttpError(404, "ACME isn't enabled for this CA");
        const base = (o.publicUrl ?? `${(req.socket as { encrypted?: boolean }).encrypted ? "https" : "http"}://${String(req.headers.host ?? "localhost")}`).replace(/\/+$/, "");
        const server = acmeFor(row, `${base}/v1/pki/acme/${row.id}`);
        const body = method === "POST" ? (await readRaw(req, 256 * 1024)).toString("utf8") : undefined;
        const r = await server.handle({ method, path: rest || "/", headers: Object.fromEntries(Object.entries(req.headers).map(([k, x]) => [k, Array.isArray(x) ? x.join(",") : x])), body });
        const isJson = typeof r.body === "object";
        return res.writeHead(r.status, { ...(isJson ? { "content-type": "application/json" } : {}), ...r.headers }).end(isJson ? JSON.stringify(r.body) : r.body);
      }

      if (kind === "est") {
        if (row.config.est !== "true") throw new HttpError(404, "EST isn't enabled for this CA");
        const op = rest.replace(/^\//, "");
        if (op === "cacerts" && method === "GET") return sendHttp(res, estCaCerts({ caCertPem: row.certificate!, chainPem: row.chain ?? undefined }));
        if (op === "csrattrs" && method === "GET") return res.writeHead(204).end();
        if ((op === "simpleenroll" || op === "simplereenroll") && method === "POST") {
          const v = await o.basicAuth(req, ip);
          if (!canTool(v, row.projectId, "write")) throw new HttpError(403, "no write access to this CA's project");
          const body = await readRaw(req, 64 * 1024);
          // Re-enrollment is authorised like enrollment (by the identity), not by a TLS client certificate.
          const tpl = await d.store.getCertTemplate(row.id, String(row.config.estTemplate ?? ""));
          const policy = openTemplate(d, o.workspaceId, row, tpl);
          const r = await estSimpleEnroll({
            body: body.toString("latin1"),
            ca: caMaterial(d, row, o.workspaceId),
            issue: { template: policy.template, keyUsages: policy.keyUsages, extendedKeyUsages: policy.extendedKeyUsages, ttlDays: policy.defaultTtlDays, now: d.now() },
          });
          if (r.status === 200) await recordFromPkcs7(row, r.body, `est:${v.identity.name}`);
          return sendHttp(res, r);
        }
        throw new HttpError(404, "not found");
      }

      if (kind === "scep") {
        if (!row.config.scepChallengeHash) throw new HttpError(404, "SCEP isn't enabled for this CA");
        const operation = url.searchParams.get("operation") ?? "";
        if (operation === "GetCACaps") return sendHttp(res, scepGetCaCaps());
        if (operation === "GetCACert") return sendHttp(res, scepGetCaCert({ caCertPem: row.certificate!, chainPem: row.chain ?? undefined }));
        if (operation === "PKIOperation") {
          const msg = method === "POST" ? new Uint8Array(await readRaw(req, 256 * 1024)) : scepDecodeGetMessage(url.searchParams.get("message") ?? "");
          const tpl = await d.store.getCertTemplate(row.id, String(row.config.scepTemplate ?? ""));
          const policy = openTemplate(d, o.workspaceId, row, tpl);
          const want = Buffer.from(String(row.config.scepChallengeHash), "hex");
          const r = await scepPkiOperation(
            {
              ca: caMaterial(d, row, o.workspaceId),
              verifyChallenge: (pw) => {
                if (pw === undefined || want.length !== 32) return false;
                return timingSafeEqual(createHash("sha256").update(pw).digest(), want);
              },
              isRevoked: async (serialHex) => (await d.store.getCertificate(row.id, serialHex.replace(/^(00)+/, "").toLowerCase()))?.status === "revoked",
              issue: { template: policy.template, keyUsages: policy.keyUsages, extendedKeyUsages: policy.extendedKeyUsages, ttlDays: policy.defaultTtlDays },
              now: d.now(),
            },
            msg,
          );
          if (r.outcome.status === "success" && r.outcome.serialHex) await recordScep(row, r.outcome.serialHex);
          o.log("scep", { ca: row.name, ...r.outcome });
          return sendHttp(res, r);
        }
        throw new HttpError(400, "unknown SCEP operation");
      }
      throw new HttpError(404, "not found");
    } catch (e) {
      const status = e instanceof HttpError ? e.status : e instanceof PolicyError || e instanceof KmsError ? 400 : (e as Error).name === "ApprovalError" ? 403 : 500;
      if (status === 500) o.log("pki api error", { error: (e as Error).message.slice(0, 300) });
      if (!res.headersSent) sendJson(res, status, { error: { message: status === 500 ? "internal error (see the agent's logs)" : (e as Error).message } });
    }
  };

  /** EST answers with a certs-only PKCS#7; record what was issued so it can be revoked. */
  async function recordFromPkcs7(row: CaRow, body: string | Uint8Array | Record<string, unknown>, by: string) {
    const { parseCertsOnly, parseCertificate, toPem, x509 } = await import("../src/lib/pki");
    const der = Buffer.from(String(body).replace(/\s+/g, ""), "base64");
    for (const c of parseCertsOnly(new Uint8Array(der))) {
      const pem = toPem(new x509.X509Certificate(new Uint8Array(c)));
      const info = parseCertificate(pem);
      await d.store.insertCertificate({ caId: row.id, serial: info.serialHex.replace(/^(00)+/, "").toLowerCase(), commonName: info.commonName ?? "", sans: [...info.sans.dns, ...info.sans.ip, ...info.sans.email, ...info.sans.uri], certificate: pem, notBefore: info.notBefore, notAfter: info.notAfter, issuedTo: by.slice(0, 120) });
      await d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: "pki.certificate_issued", targetType: "cert_authority", targetId: row.id, meta: { serial: info.serialHex, commonName: info.commonName ?? "", by, via: "est" } });
    }
  }

  async function recordScep(row: CaRow, serialHex: string) {
    // SCEP's response is encrypted to the requester; the audit trail records the serial.
    await d.store.audit({ workspaceId: o.workspaceId, actor: "worker", action: "pki.certificate_issued", targetType: "cert_authority", targetId: row.id, meta: { serial: serialHex, via: "scep" } });
  }
}

/** ACME state kept in Keysquid's database (through the agent API); nonces in memory. */
export function storeAcmeStorage(store: EngineStore, caId: string, nonces: MemoryAcmeStorage = new MemoryAcmeStorage(), mac?: (label: string, data: unknown) => string): AcmeStorage {
  // Every object the agent writes carries its MAC; anything the control plane edits or invents
  // (e.g. marking an authorization "valid" without a challenge) fails the check and is ignored.
  const sign = (kind: string, x: Record<string, unknown>) => (mac ? { ...x, __r8tag: mac(`acme:${caId}:${kind}`, x) } : x);
  const plainOf = (kind: string) => (x: unknown) => sign(kind, JSON.parse(JSON.stringify(x)) as Record<string, unknown>);
  const date = (x: unknown) => (x === undefined || x === null ? undefined : new Date(x as string));
  const verified = (kind: string, r: Record<string, unknown> | null | undefined) => {
    if (!r) return null;
    if (!mac) return r;
    const { __r8tag: tag, ...rest } = r;
    return tag === mac(`acme:${caId}:${kind}`, rest) ? rest : null;
  };
  const get = async <T>(kind: AcmeKind, id: string, fix: (r: Record<string, unknown>) => T) => {
    const r = verified(kind, await store.acmeGet(caId, kind, id));
    return r ? fix(r) : null;
  };
  const account = (r: Record<string, unknown>) => ({ ...r, createdAt: date(r.createdAt) }) as unknown as AcmeAccount;
  const order = (r: Record<string, unknown>) => ({ ...r, expires: date(r.expires) }) as unknown as AcmeOrder;
  const authz = (r: Record<string, unknown>) => ({ ...r, expires: date(r.expires) }) as unknown as AcmeAuthorization;
  const challenge = (r: Record<string, unknown>) => ({ ...r, ...(r.validated ? { validated: date(r.validated) } : {}) }) as unknown as AcmeChallenge;
  const cert = (r: Record<string, unknown>) => r as unknown as AcmeCertificate;
  return {
    saveNonce: (n, e) => nonces.saveNonce(n, e),
    consumeNonce: (n, now) => nonces.consumeNonce(n, now),
    createAccount: (a) => store.acmePut(caId, "account", a.id, a.thumbprint, plainOf("account")(a)),
    updateAccount: (a) => store.acmePut(caId, "account", a.id, a.thumbprint, plainOf("account")(a)),
    getAccount: (id) => get("account", id, account),
    findAccountByThumbprint: async (tp) => {
      const r = verified("account", (await store.acmeFind(caId, "account", tp))[0]);
      return r ? account(r) : null;
    },
    createOrder: (x) => store.acmePut(caId, "order", x.id, x.accountId, plainOf("order")(x)),
    updateOrder: (x) => store.acmePut(caId, "order", x.id, x.accountId, plainOf("order")(x)),
    getOrder: (id) => get("order", id, order),
    listOrderIds: async (accountId) => (await store.acmeFind(caId, "order", accountId)).filter((r) => verified("order", r)).map((r) => String(r.id)),
    createAuthorization: (x) => store.acmePut(caId, "authz", x.id, null, plainOf("authz")(x)),
    updateAuthorization: (x) => store.acmePut(caId, "authz", x.id, null, plainOf("authz")(x)),
    getAuthorization: (id) => get("authz", id, authz),
    createChallenge: (x) => store.acmePut(caId, "challenge", x.id, null, plainOf("challenge")(x)),
    updateChallenge: (x) => store.acmePut(caId, "challenge", x.id, null, plainOf("challenge")(x)),
    getChallenge: (id) => get("challenge", id, challenge),
    createCertificate: (x) => store.acmePut(caId, "cert", x.id, x.serialHex, plainOf("cert")(x)),
    updateCertificate: (x) => store.acmePut(caId, "cert", x.id, x.serialHex, plainOf("cert")(x)),
    getCertificate: (id) => get("cert", id, cert),
    findCertificateBySerial: async (serial) => {
      const r = verified("cert", (await store.acmeFind(caId, "cert", serial))[0]);
      return r ? cert(r) : null;
    },
  };
}
