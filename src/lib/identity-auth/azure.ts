// Azure auth: an Entra ID access token (e.g. from managed identity IMDS) for the configured resource.

import { audList, checkStandardClaims, decodeJwt, verifyWithKeySource } from "./jwt-core";
import type { AzureAuthConfig, AzureLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, toList } from "./util";

const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

export async function verifyAzure(config: AzureAuthConfig, payload: AzureLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  const tenantId = (config?.tenantId ?? "").toLowerCase();
  // GUID only: it is interpolated into the JWKS URL and must equal the tid claim.
  if (!GUID_RE.test(tenantId)) fail("bad_config", "azure tenantId must be the tenant GUID");
  if (!config.resource) fail("bad_config", "azure resource required");

  const decoded = decodeJwt(payload?.jwt);
  // Tokens for Microsoft Graph carry a header nonce and are not verifiable by third parties; use another resource.
  await verifyWithKeySource(decoded, { kind: "jwks-url", url: `https://login.microsoftonline.com/${tenantId}/discovery/v2.0/keys` }, deps);
  const p = decoded.payload;

  const resource = config.resource;
  const audiences = [resource, resource.endsWith("/") ? resource.slice(0, -1) : `${resource}/`];
  checkStandardClaims(
    p,
    {
      issuers: [`https://sts.windows.net/${tenantId}/`, `https://login.microsoftonline.com/${tenantId}/v2.0`],
      audiences,
    },
    deps
  );
  if (typeof p.tid !== "string" || p.tid.toLowerCase() !== tenantId) fail("bad_issuer", "Azure tenant mismatch");
  const oid = typeof p.oid === "string" ? p.oid.toLowerCase() : "";
  if (!oid) fail("invalid_token", "Azure token has no oid claim");
  const allowed = toList(config.allowedServicePrincipalIds).map((s) => s.toLowerCase());
  if (allowed.length && !allowed.includes(oid)) fail("principal_not_allowed", "Azure service principal not allowed");

  const claims: Record<string, string> = { oid, tid: tenantId, aud: audList(p)[0] ?? "" };
  if (typeof p.appid === "string") claims.appid = p.appid;
  if (typeof p.azp === "string") claims.azp = p.azp;
  if (typeof p.xms_mirid === "string") claims.xms_mirid = p.xms_mirid;
  return { method: "azure", subject: oid, claims };
}
