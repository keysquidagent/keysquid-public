// GCP auth: a Google-signed ID token (from the metadata server or iamcredentials generateIdToken) minted for our
// configured audience. "gce" additionally requires the compute_engine claims (metadata server with format=full).

import { checkStandardClaims, decodeJwt, verifyWithKeySource } from "./jwt-core";
import type { GcpAuthConfig, GcpLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, getPath, toList } from "./util";

export const GOOGLE_JWKS_URL = "https://www.googleapis.com/oauth2/v3/certs";
const GOOGLE_ISSUERS = ["https://accounts.google.com", "accounts.google.com"];
const SA_EMAIL_PROJECT_RE = /^[a-z0-9][a-z0-9-]*@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$/;

export async function verifyGcp(config: GcpAuthConfig, payload: GcpLoginPayload, deps: VerifyDeps = {}): Promise<Verified> {
  if (!config?.audience) fail("bad_config", "gcp audience required");
  if (config.type !== "id-token" && config.type !== "gce") fail("bad_config", "gcp type must be id-token or gce");
  const serviceAccounts = toList(config.allowedServiceAccounts).map((s) => s.toLowerCase());
  const projects = toList(config.allowedProjects);
  const zones = toList(config.allowedZones);
  // Zones are shared by all GCP customers, so they cannot be the only binding.
  if (serviceAccounts.length === 0 && projects.length === 0) {
    fail("bad_config", "configure allowedServiceAccounts or allowedProjects");
  }

  const decoded = decodeJwt(payload?.jwt);
  await verifyWithKeySource(decoded, { kind: "jwks-url", url: GOOGLE_JWKS_URL }, deps);
  const p = decoded.payload;
  checkStandardClaims(p, { issuers: GOOGLE_ISSUERS, audiences: [config.audience] }, deps);

  const email = typeof p.email === "string" ? p.email.toLowerCase() : "";
  if (!email) fail("invalid_token", "GCP ID token has no email claim");
  if (p.email_verified !== true && p.email_verified !== "true") fail("invalid_token", "GCP ID token email not verified");
  if (serviceAccounts.length && !serviceAccounts.includes(email)) fail("service_account_not_allowed", "GCP service account not allowed");

  const claims: Record<string, string> = { email, sub: String(p.sub ?? "") };
  if (config.type === "gce") {
    const ce = getPath(p, "google.compute_engine") as Record<string, unknown> | undefined;
    if (!ce || typeof ce !== "object") fail("invalid_token", "GCE token missing compute_engine claims (request with format=full)");
    const projectId = String(ce!.project_id ?? "");
    const zone = String(ce!.zone ?? "");
    if (projects.length && !projects.includes(projectId)) fail("project_not_allowed", "GCP project not allowed");
    if (zones.length && !zones.includes(zone)) fail("zone_not_allowed", "GCP zone not allowed");
    Object.assign(claims, {
      projectId,
      zone,
      instanceId: String(ce!.instance_id ?? ""),
      instanceName: String(ce!.instance_name ?? ""),
    });
  } else if (projects.length) {
    const projectId = SA_EMAIL_PROJECT_RE.exec(email)?.[1];
    if (!projectId || !projects.includes(projectId)) fail("project_not_allowed", "GCP project not allowed");
    claims.projectId = projectId!;
  }
  return { method: "gcp", subject: email, claims };
}
