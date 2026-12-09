// OCI auth (Infisical-style): the client signs GET /20160918/users/<userOcid> to its region's identity endpoint
// with its API key; we replay it to the pinned identity host and check the returned user's tenancy and name.

import { httpJson } from "./http";
import type { OciAuthConfig, OciLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, requireString, toList } from "./util";

const OCI_HOST_RE = /^identity\.[a-z]{2}-[a-z]+-[1-9]\.oraclecloud\.com$/;
const USER_OCID_RE = /^ocid1\.user\.oc[0-9]+\.[a-z0-9-]*\.[a-z0-9]{1,128}$/;
const TENANCY_OCID_RE = /^ocid1\.tenancy\.oc[0-9]+\.[a-z0-9-]*\.[a-z0-9]{1,128}$/;
const SIG_PARAM_RE = /^([A-Za-z]+)\s*=\s*"([^"]*)"$/;

export function parseOciKeyId(authorization: string): { tenancy: string; user: string; fingerprint: string } | null {
  const h = authorization.trim();
  if (!h.toLowerCase().startsWith("signature ")) return null;
  const params = new Map<string, string>();
  for (const raw of h.slice("signature ".length).split(",")) {
    const m = SIG_PARAM_RE.exec(raw.trim());
    if (!m) return null;
    const name = m[1]!.toLowerCase();
    if (params.has(name)) return null;
    params.set(name, m[2]!);
  }
  const segs = params.get("keyid")?.split("/");
  if (!segs || segs.length !== 3 || segs.some((s) => !s)) return null;
  return { tenancy: segs[0]!, user: segs[1]!, fingerprint: segs[2]! };
}

export async function verifyOci(config: OciAuthConfig, payload: OciLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  if (!config?.tenancyOcid || !TENANCY_OCID_RE.test(config.tenancyOcid)) fail("bad_config", "valid tenancyOcid required");
  const userOcid = requireString(payload?.userOcid, "userOcid", 256);
  if (!USER_OCID_RE.test(userOcid)) fail("bad_request", "invalid userOcid");
  const headers = payload.headers ?? ({} as OciLoginPayload["headers"]);
  const host = requireString(headers.host, "headers.host", 128).toLowerCase();
  const authorization = requireString(headers.authorization, "headers.authorization", 4096);
  if (!OCI_HOST_RE.test(host)) fail("ssrf_blocked", "OCI host must be identity.<region>.oraclecloud.com");
  if (/[\r\n\0]/.test(authorization)) fail("bad_request", "invalid authorization header");

  const keyId = parseOciKeyId(authorization);
  if (!keyId) fail("bad_request", "authorization must be an OCI API-key signature (keyId=<tenancy>/<user>/<fingerprint>)");
  if (keyId!.user !== userOcid) fail("signer_mismatch", "signing user does not match userOcid");
  if (keyId!.tenancy !== config.tenancyOcid) fail("tenancy_not_allowed", "OCI tenancy not allowed");

  const fwd: Record<string, string> = { authorization, accept: "application/json" };
  for (const k of ["x-date", "date"] as const) {
    const v = headers[k];
    if (typeof v === "string" && v && !/[\r\n\0]/.test(v) && v.length < 64) fwd[k] = v;
  }
  const { status, json } = await httpJson<{ id?: string; name?: string; compartmentId?: string }>(
    `https://${host}/20160918/users/${userOcid}`,
    { headers: fwd, maxBytes: 64 * 1024 },
    deps
  );
  if (status !== 200) fail("invalid_credentials", `OCI rejected the signed request (status ${status})`);
  if (json?.id !== userOcid) fail("upstream_bad_response", "OCI returned a different user");
  if (json.compartmentId !== config.tenancyOcid) fail("tenancy_not_allowed", "OCI user is not in the configured tenancy");
  const name = typeof json.name === "string" ? json.name : "";
  const allowed = toList(config.allowedUsernames);
  if (allowed.length && !allowed.includes(name)) fail("username_not_allowed", "OCI username not allowed");
  return { method: "oci", subject: userOcid, claims: { userOcid, username: name, tenancyOcid: config.tenancyOcid } };
}
