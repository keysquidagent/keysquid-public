import { createHash } from "node:crypto";
import { ctx as vctx, openJson, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import {
  buildCrl,
  buildOcspErrorResponse,
  buildOcspResponse,
  createCa,
  importSignedIntermediate,
  issueCertificate,
  parseCertificate,
  parseOcspRequest,
  PolicyError,
  REASON_CODES,
  type CaMaterial,
  type CertificateTemplate,
  type IssueCertificateResult,
  type KeyAlgorithm,
  type RevocationReason,
  type SubjectAltNames,
} from "@/lib/pki";
import { EKU_OIDS, KEY_USAGE_FLAGS, type ExtendedKeyUsageName, type KeyUsageName } from "@/lib/pki/info";
import { normalizeSerialHex } from "@/lib/pki/keys";
import { createSshCa, signSshCertificate, type SshCaAlgorithm } from "@/lib/ssh-ca";
import type { EngineDeps } from "./deps";
import type { CaRow, CertTemplateRow, JobRow } from "./store";
import { ApprovalError, requireApproved } from "./rotate";

/**
 * Certificate authorities, inside the agent. The agent generates every CA key,
 * seals it to itself together with what it was generated for (which CA,
 * subject, algorithm, parent, project, and the exact certificate), and refuses
 * a row whose columns disagree with that sealed copy. So the control plane can
 * store and schedule, but can't swap a key between CAs, re-point a CA at a
 * different certificate, or (with approvals on) loosen a CA or template the
 * owner didn't sign.
 */

export const X509_KEY_ALGORITHMS: KeyAlgorithm[] = ["EC-P256", "EC-P384", "RSA-2048", "RSA-4096"];
export const SSH_KEY_ALGORITHMS: SshCaAlgorithm[] = ["ed25519", "ecdsa-p256", "rsa-4096"];

export type CaSealed = {
  caId: string;
  kind: "x509" | "ssh";
  type: string;
  subject: string;
  keyAlgorithm: string;
  parentId: string | null;
  projectId: string | null;
  keyPem: string;
  /** sha256 of the certificate this key is used with (x509, once it has one). */
  certSha256: string | null;
  /** sha256 of the CSR waiting for an external signature. */
  csrSha256: string | null;
  /** SSH CA public key line. */
  publicKey?: string;
};

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const list = (v: string | undefined) => (v ?? "").split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
const bool = (v: string | undefined) => v === "true";

function sealCa(d: EngineDeps, row: CaRow, extra: Pick<CaSealed, "keyPem" | "certSha256" | "csrSha256" | "publicKey">) {
  const s: CaSealed = { caId: row.id, kind: row.kind, type: row.type, subject: row.subject, keyAlgorithm: row.keyAlgorithm, parentId: row.parentId ?? null, projectId: row.projectId ?? null, ...extra };
  return sealJson(d.pub, s, row.kind === "ssh" ? vctx.sshCa(row.id) : vctx.ca(row.id));
}

/** Open a CA's sealed key after checking the owner approved the CA and the row still matches what was sealed. */
export function openCaKey(d: EngineDeps, row: CaRow): CaSealed {
  if (d.approvals) requireApproved(d, { kind: "ca", row }, row.name);
  if (!row.keySealed) throw new Error(`The CA “${row.name}” has no key yet.`);
  let s: CaSealed;
  try {
    s = openJson<CaSealed>(d.keys, row.keySealed, row.kind === "ssh" ? vctx.sshCa(row.id) : vctx.ca(row.id));
  } catch {
    throw new Error(`The key stored for CA “${row.name}” wasn't sealed for it by this agent. Refusing to use it.`);
  }
  const same = s.caId === row.id && s.kind === row.kind && s.type === row.type && s.subject === row.subject && s.keyAlgorithm === row.keyAlgorithm && (s.parentId ?? null) === (row.parentId ?? null) && (s.projectId ?? null) === (row.projectId ?? null);
  if (!same) throw new Error(`CA “${row.name}”'s stored settings don't match what its key was generated for. Refusing to use it.`);
  if (row.kind === "x509" && row.certificate && s.certSha256 !== sha(row.certificate)) throw new Error(`CA “${row.name}”'s certificate was changed after the agent set it up. Refusing to use it.`);
  if (row.kind === "ssh" && s.publicKey !== row.publicKey) throw new Error(`SSH CA “${row.name}”'s public key was changed after the agent set it up. Refusing to use it.`);
  return s;
}

/** The CA's certificate + key for signing, only for an active, approved, untampered X.509 CA of this workspace. */
export function caMaterial(d: EngineDeps, row: CaRow, workspaceId: string): CaMaterial {
  if (row.workspaceId !== workspaceId || row.kind !== "x509") throw new Error("CA not found");
  if (row.status !== "active" || !row.certificate) {
    if (row.status === "disabled") d.approvals?.invalidate?.("ca", row.id);
    throw new Error(`CA “${row.name}” isn't active.`);
  }
  const s = openCaKey(d, row);
  return {
    certPem: row.certificate,
    keyPem: s.keyPem,
    chainPem: row.chain ?? undefined,
    crlDistributionPoints: list(row.config.crlUrl),
    ocspUrls: list(row.config.ocspUrl),
    caIssuerUrls: list(row.config.caIssuersUrl),
  };
}

// ── Templates ────────────────────────────────────────────────────────────────

export type TemplatePolicy = { template: CertificateTemplate; keyUsages: KeyUsageName[]; extendedKeyUsages: ExtendedKeyUsageName[]; defaultTtlDays: number };

/** Template rows store flat strings (so they can be signed); this turns them into a deny-by-default policy. */
export function templateFromConfig(cfg: Record<string, string>): TemplatePolicy {
  const keyUsages = (list(cfg.keyUsages).length ? list(cfg.keyUsages) : ["digitalSignature", "keyEncipherment"]) as KeyUsageName[];
  const extendedKeyUsages = (list(cfg.extendedKeyUsages).length ? list(cfg.extendedKeyUsages) : ["serverAuth"]) as ExtendedKeyUsageName[];
  for (const u of keyUsages) if (!(u in KEY_USAGE_FLAGS)) throw new PolicyError(`template: unknown key usage ${u}`);
  for (const u of extendedKeyUsages) if (!(u in EKU_OIDS)) throw new PolicyError(`template: unknown extended key usage ${u}`);
  const maxTtlDays = Math.max(1, Math.min(Number(cfg.maxTtlDays) || 90, 3650));
  const template: CertificateTemplate = {
    allowedDomains: list(cfg.allowedDomains),
    allowSubdomains: bool(cfg.allowSubdomains),
    allowWildcards: bool(cfg.allowWildcards),
    allowNonDnsCommonName: bool(cfg.allowNonDnsCommonName),
    allowedCommonNames: list(cfg.allowedCommonNames),
    requireCommonName: bool(cfg.requireCommonName),
    allowIpSans: bool(cfg.allowIpSans),
    allowedIpRanges: list(cfg.allowedIpRanges),
    allowedEmails: list(cfg.allowedEmails),
    allowedUriSans: list(cfg.allowedUriSans),
    maxTtlDays,
    allowedKeyUsages: keyUsages,
    allowedExtendedKeyUsages: extendedKeyUsages,
    ...(list(cfg.allowedKeyAlgorithms).length ? { allowedKeyAlgorithms: list(cfg.allowedKeyAlgorithms) } : {}),
  };
  return { template, keyUsages, extendedKeyUsages, defaultTtlDays: Math.min(Math.max(1, Number(cfg.defaultTtlDays) || 30), maxTtlDays) };
}

export function openTemplate(d: EngineDeps, workspaceId: string, ca: CaRow, tpl: CertTemplateRow | null): TemplatePolicy {
  if (!tpl || tpl.caId !== ca.id) throw new PolicyError("template not found for this CA");
  if (d.approvals) requireApproved(d, { kind: "certtemplate", row: tpl, workspaceId }, tpl.name);
  return templateFromConfig(tpl.config);
}

// ── Setting a CA up ──────────────────────────────────────────────────────────

async function ownCa(d: EngineDeps, workspaceId: string, id: unknown) {
  const row = typeof id === "string" ? await d.store.getCa(id) : null;
  if (!row || row.workspaceId !== workspaceId) throw new Error("CA not found");
  return row;
}

/** Job pki_create_ca: generate the key in the agent, sign (root / parent) or produce a CSR. */
export async function setupCa(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const row = await ownCa(d, job.workspaceId, p.caId);
  if (row.status !== "pending") return { status: row.status };
  if (row.keySealed && row.csr) return { csr: row.csr };
  if (row.keySealed) throw new Error("This CA already has a key.");
  if (d.approvals) requireApproved(d, { kind: "ca", row }, row.name);
  if (row.kind === "ssh") {
    if (!SSH_KEY_ALGORITHMS.includes(row.keyAlgorithm as SshCaAlgorithm)) throw new Error(`Unsupported SSH CA algorithm ${row.keyAlgorithm}`);
    const ca = createSshCa({ algorithm: row.keyAlgorithm as SshCaAlgorithm, comment: `keysquid-${row.name}`.slice(0, 64) });
    const keySealed = sealCa(d, row, { keyPem: ca.privateKeyPem, certSha256: null, csrSha256: null, publicKey: ca.publicKey });
    await d.store.updateCa(row.id, { keySealed, publicKey: ca.publicKey, status: "active" });
    await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "pki.ssh_ca_created", targetType: "cert_authority", targetId: row.id, meta: { fingerprint: ca.fingerprint, algorithm: ca.algorithm } });
    return { publicKey: ca.publicKey, fingerprint: ca.fingerprint };
  }
  if (!X509_KEY_ALGORITHMS.includes(row.keyAlgorithm as KeyAlgorithm)) throw new Error(`Unsupported key algorithm ${row.keyAlgorithm}`);
  const keyAlgorithm = row.keyAlgorithm as KeyAlgorithm;
  let ttlDays = Math.max(1, Math.min(Number(row.config.ttlDays) || (row.type === "root" ? 3650 : 1825), 36500));
  const pathLength = row.config.pathLength !== undefined && row.config.pathLength !== "" ? Number(row.config.pathLength) : undefined;
  if (row.type === "root") {
    const r = await createCa({ type: "root", subject: row.subject, keyAlgorithm, ttlDays, pathLength, now: d.now() });
    const keySealed = sealCa(d, row, { keyPem: r.keyPem, certSha256: sha(r.certPem!), csrSha256: null });
    await d.store.updateCa(row.id, { keySealed, certificate: r.certPem!, notAfter: parseCertificate(r.certPem!).notAfter, status: "active" });
    await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "pki.ca_created", targetType: "cert_authority", targetId: row.id, meta: { type: "root", serial: r.serialHex } });
    return { certificate: r.certPem };
  }
  if (row.type !== "intermediate") throw new Error(`Unknown CA type ${row.type}`);
  if (row.parentId) {
    const parent = await ownCa(d, job.workspaceId, row.parentId);
    const pm = caMaterial(d, parent, job.workspaceId);
    // Never past the parent's own expiry.
    const left = (parseCertificate(pm.certPem).notAfter.getTime() - d.now().getTime()) / 86400_000;
    ttlDays = Math.max(1, Math.min(ttlDays, Math.floor(left) - 1));
    const r = await createCa({ type: "intermediate", subject: row.subject, keyAlgorithm, ttlDays, pathLength, parent: pm, now: d.now() });
    const keySealed = sealCa(d, row, { keyPem: r.keyPem, certSha256: sha(r.certPem!), csrSha256: null });
    await d.store.updateCa(row.id, { keySealed, certificate: r.certPem!, chain: r.chainPem ?? null, notAfter: parseCertificate(r.certPem!).notAfter, status: "active" });
    await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "pki.ca_created", targetType: "cert_authority", targetId: row.id, meta: { type: "intermediate", parent: parent.id, serial: r.serialHex } });
    return { certificate: r.certPem };
  }
  const r = await createCa({ type: "intermediate", subject: row.subject, keyAlgorithm, ttlDays, pathLength, now: d.now() });
  const keySealed = sealCa(d, row, { keyPem: r.keyPem, certSha256: null, csrSha256: sha(r.csrPem!) });
  await d.store.updateCa(row.id, { keySealed, csr: r.csrPem! });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "pki.ca_csr_created", targetType: "cert_authority", targetId: row.id });
  return { csr: r.csrPem };
}

/** Job pki_import_ca: the owner pasted the certificate an external CA signed for our CSR. */
export async function importCa(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const row = await ownCa(d, job.workspaceId, p.caId);
  if (row.status !== "pending" || !row.keySealed || !row.csr || row.certificate) throw new Error("This CA isn't waiting for a signed certificate.");
  const s = openCaKey(d, row);
  if (s.csrSha256 !== sha(row.csr)) throw new Error("This CA's CSR was changed after the agent made it. Refusing to import.");
  const r = await importSignedIntermediate({ keyPem: s.keyPem, certPem: String(p.certificate ?? ""), chainPem: String(p.chain ?? ""), now: d.now() });
  const keySealed = sealCa(d, row, { keyPem: s.keyPem, certSha256: sha(r.certPem), csrSha256: s.csrSha256 });
  await d.store.updateCa(row.id, { keySealed, certificate: r.certPem, chain: r.chainPem, notAfter: r.notAfter, status: "active" });
  await d.store.audit({ workspaceId: job.workspaceId, actor: "worker", action: "pki.ca_imported", targetType: "cert_authority", targetId: row.id, meta: { serial: r.serialHex } });
  return { certificate: r.certPem };
}

// ── Issuing ──────────────────────────────────────────────────────────────────

export type IssueRequest = { csr?: string; generateKey?: KeyAlgorithm; commonName?: string; sans?: SubjectAltNames; ttlDays?: number; requestedBy: string; useCsrSubject?: boolean };

export async function issueFromTemplate(d: EngineDeps, workspaceId: string, ca: CaRow, tpl: CertTemplateRow | null, req: IssueRequest): Promise<IssueCertificateResult> {
  const policy = openTemplate(d, workspaceId, ca, tpl);
  const material = caMaterial(d, ca, workspaceId);
  if (req.generateKey && !X509_KEY_ALGORITHMS.includes(req.generateKey)) throw new PolicyError(`unsupported key algorithm ${req.generateKey}`);
  const capDays = Number(ca.config.maxTtlDays) || Infinity;
  const ttlDays = req.ttlDays !== undefined && Number.isFinite(req.ttlDays) ? req.ttlDays : Math.min(policy.defaultTtlDays, capDays);
  if (ttlDays > capDays) throw new PolicyError(`requested TTL exceeds this CA's maximum of ${capDays} days`);
  const r = await issueCertificate({
    ca: material,
    csrPem: req.csr,
    generateKey: req.generateKey,
    commonName: req.useCsrSubject ? undefined : req.commonName,
    useCsrSubject: req.useCsrSubject,
    sans: req.sans,
    ttlDays,
    template: policy.template,
    keyUsages: policy.keyUsages,
    extendedKeyUsages: policy.extendedKeyUsages,
    now: d.now(),
  });
  const info = parseCertificate(r.certPem);
  // Record it before handing it out: a certificate nobody can revoke must not exist.
  await d.store.insertCertificate({ caId: ca.id, serial: normalizeSerialHex(r.serialHex), commonName: info.commonName ?? "", sans: [...info.sans.dns, ...info.sans.ip, ...info.sans.email, ...info.sans.uri], certificate: r.certPem, notBefore: r.notBefore, notAfter: r.notAfter, issuedTo: req.requestedBy.slice(0, 120) });
  await d.store.audit({ workspaceId, actor: "worker", action: "pki.certificate_issued", targetType: "cert_authority", targetId: ca.id, meta: { serial: normalizeSerialHex(r.serialHex), commonName: info.commonName ?? "", template: tpl!.name, by: req.requestedBy.slice(0, 120), notAfter: r.notAfter.toISOString() } });
  return r;
}

/** Job pki_issue: from the dashboard; a generated private key is sealed to the browser tab only. */
export async function issueJob(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const ca = await ownCa(d, job.workspaceId, p.caId);
  const tpl = await d.store.getCertTemplate(ca.id, String(p.templateId ?? ""));
  let sans: SubjectAltNames | undefined;
  try {
    sans = p.sans ? (JSON.parse(p.sans) as SubjectAltNames) : undefined;
  } catch {
    throw new Error("bad SAN list");
  }
  if (p.generateKey && !p.ephemeralPub) throw new Error("A generated key can only be returned to a browser tab.");
  const tab = p.ephemeralPub ? publicKeyFromRaw(p.ephemeralPub) : null;
  try {
    const r = await issueFromTemplate(d, job.workspaceId, ca, tpl, {
      csr: p.csr || undefined,
      generateKey: (p.generateKey || undefined) as KeyAlgorithm | undefined,
      commonName: p.commonName || undefined,
      sans,
      ttlDays: p.ttlDays ? Number(p.ttlDays) : undefined,
      requestedBy: String(p.by ?? "dashboard"),
    });
    return {
      serial: normalizeSerialHex(r.serialHex),
      certificate: r.certPem,
      chain: r.chainPem,
      notAfter: r.notAfter.toISOString(),
      ...(r.keyPem && tab ? { sealed: sealJson(tab, { keyPem: r.keyPem }, vctx.reveal(p.ephemeralPub!)) } : {}),
    };
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this CA and template with your passkey first (${e.message}).`);
    throw e;
  }
}

// ── Revocation: CRL and OCSP ─────────────────────────────────────────────────

const reasonName = (code: number | null): RevocationReason | undefined => (code === null ? undefined : (Object.entries(REASON_CODES).find(([, v]) => v === code)?.[0] as RevocationReason | undefined));

export async function publishCrl(d: EngineDeps, workspaceId: string, ca: CaRow) {
  const material = caMaterial(d, ca, workspaceId);
  const fromStore = await d.store.revokedCertificates(ca.id);
  // Revocation is one-way: once the agent has seen a serial revoked it stays on every CRL it signs,
  // even if the control plane later "un-revokes" it.
  for (const r of fromStore) d.approvals?.remember?.(`rev:${ca.id}:${r.serial}`);
  const known = new Set(fromStore.map((r) => r.serial));
  const revoked = [...fromStore, ...(d.approvals?.remembered?.(`rev:${ca.id}:`) ?? []).filter((s) => !known.has(s)).map((serial) => ({ serial, revokedAt: d.now().toISOString(), reason: null }))];
  const now = d.now();
  const hours = Math.max(1, Math.min(Number(ca.config.crlHours) || 24, 24 * 30));
  const crl = await buildCrl({ ca: material, revoked: revoked.map((r) => ({ serialHex: r.serial, revokedAt: new Date(r.revokedAt), reason: reasonName(r.reason) })), thisUpdate: now, nextUpdate: new Date(now.getTime() + hours * 3600_000) });
  await d.store.setCaCrl(ca.id, crl.pem);
  return { revoked: revoked.length, crlNumber: crl.crlNumber.toString() };
}

/** Rebuild CRLs that are older than `maxAgeMs` (all of them when forced). Runs on a timer in the agent. */
export async function refreshCrls(d: EngineDeps, workspaceId: string, o: { maxAgeMs?: number; log?: (m: string, e?: Record<string, unknown>) => void } = {}) {
  const maxAge = o.maxAgeMs ?? 50 * 60_000;
  let published = 0;
  let failed = 0;
  for (const ca of await d.store.listActiveCas("x509")) {
    if (ca.workspaceId !== workspaceId || !ca.keySealed || !ca.certificate) continue;
    if (ca.crlUpdatedAt && d.now().getTime() - new Date(ca.crlUpdatedAt).getTime() < maxAge) continue;
    try {
      await publishCrl(d, workspaceId, ca);
      published++;
    } catch (e) {
      failed++;
      o.log?.("CRL refresh failed", { ca: ca.id, error: (e as Error).message.slice(0, 200) });
    }
  }
  return { published, failed };
}

/** Job pki_crl: rebuild one CA's CRL right after a revocation. */
export async function crlJob(d: EngineDeps, job: JobRow) {
  const ca = await ownCa(d, job.workspaceId, (job.payload as Record<string, string>).caId);
  return publishCrl(d, job.workspaceId, ca);
}

export async function ocspRespond(d: EngineDeps, workspaceId: string, ca: CaRow, request: Uint8Array): Promise<Uint8Array> {
  let req;
  try {
    req = parseOcspRequest(request);
  } catch {
    return buildOcspErrorResponse("malformedRequest");
  }
  let material: CaMaterial;
  try {
    material = caMaterial(d, ca, workspaceId);
  } catch {
    return buildOcspErrorResponse("unauthorized");
  }
  const now = d.now();
  return buildOcspResponse({
    ca: material,
    request: req,
    producedAt: now,
    nextUpdate: new Date(now.getTime() + 3600_000),
    statuses: async (serial) => {
      const c = await d.store.getCertificate(ca.id, normalizeSerialHex(serial));
      if (!c || c.caId !== ca.id) return "unknown";
      if (c.status === "revoked") d.approvals?.remember?.(`rev:${ca.id}:${c.serial}`);
      if (c.status !== "revoked" && d.approvals?.remembered?.(`rev:${ca.id}:`).includes(c.serial)) return { status: "revoked", revokedAt: now, reason: undefined };
      if (c.status === "revoked") return { status: "revoked", revokedAt: c.revokedAt ? new Date(c.revokedAt) : now, reason: reasonName(c.revocationReason) };
      return "good";
    },
  });
}

// ── SSH certificates ─────────────────────────────────────────────────────────

export type SshSignRequest = { publicKey: string; principals: string[]; certType?: string; ttlSeconds?: number; keyId?: string; requestedBy: string };

const PRINCIPAL = /^[A-Za-z0-9._@-]{1,128}$/;
const principalAllowed = (p: string, allowed: string[]) => allowed.some((a) => (a.endsWith("*") ? p.startsWith(a.slice(0, -1)) : a === p));

export async function signSsh(d: EngineDeps, workspaceId: string, ca: CaRow, req: SshSignRequest) {
  if (ca.workspaceId !== workspaceId || ca.kind !== "ssh") throw new Error("SSH CA not found");
  if (ca.status !== "active" || !ca.publicKey) {
    if (ca.status === "disabled") d.approvals?.invalidate?.("ca", ca.id);
    throw new Error(`SSH CA “${ca.name}” isn't active.`);
  }
  const s = openCaKey(d, ca);
  const certType = ca.type === "host" ? "host" : "user";
  if (req.certType && req.certType !== certType) throw new PolicyError(`this CA signs ${certType} certificates only`);
  const allowed = list(ca.config.allowedPrincipals);
  const principals = [...new Set(req.principals.map((x) => String(x).trim()).filter(Boolean))];
  if (!principals.length) throw new PolicyError("at least one principal is required");
  if (principals.length > 32) throw new PolicyError("too many principals");
  for (const p of principals) {
    if (!PRINCIPAL.test(p)) throw new PolicyError(`invalid principal "${p}"`);
    if (!principalAllowed(p, allowed)) throw new PolicyError(`principal "${p}" isn't allowed by this CA`);
  }
  const maxTtl = Math.max(60, Math.min(Number(ca.config.maxTtlSeconds) || 86400, 30 * 86400));
  const ttl = Math.max(60, Math.min(req.ttlSeconds && Number.isFinite(req.ttlSeconds) ? Math.round(req.ttlSeconds) : Math.min(3600, maxTtl), maxTtl));
  const now = d.now();
  const validAfter = new Date(now.getTime() - 60_000);
  const validBefore = new Date(now.getTime() + ttl * 1000);
  const keyId = (req.keyId || req.requestedBy).replace(/[^\x20-\x7e]/g, "").slice(0, 120) || "keysquid";
  let r;
  try {
    r = signSshCertificate({ caPrivateKey: s.keyPem, publicKey: req.publicKey, certType, keyId, principals, validAfter, validBefore });
  } catch (e) {
    throw new PolicyError((e as Error).message);
  }
  const serial = r.serial.toString(16);
  await d.store.insertCertificate({ caId: ca.id, serial, commonName: keyId, sans: principals, certificate: r.certificate, notBefore: validAfter, notAfter: validBefore, issuedTo: req.requestedBy.slice(0, 120) });
  await d.store.audit({ workspaceId, actor: "worker", action: "pki.ssh_certificate_signed", targetType: "cert_authority", targetId: ca.id, meta: { serial, keyId, principals, ttlSeconds: ttl, by: req.requestedBy.slice(0, 120) } });
  return { certificate: r.certificate, serial, validBefore: validBefore.toISOString(), principals };
}

/** Job ssh_sign: from the dashboard. The certificate is public; the user keeps their private key. */
export async function sshSignJob(d: EngineDeps, job: JobRow) {
  const p = job.payload as Record<string, string>;
  const ca = await ownCa(d, job.workspaceId, p.caId);
  try {
    return await signSsh(d, job.workspaceId, ca, { publicKey: String(p.publicKey ?? ""), principals: String(p.principals ?? "").split(","), ttlSeconds: p.ttlSeconds ? Number(p.ttlSeconds) : undefined, requestedBy: String(p.by ?? "dashboard") });
  } catch (e) {
    if (e instanceof ApprovalError) throw new Error(`Approve this SSH CA with your passkey first (${e.message}).`);
    throw e;
  }
}
