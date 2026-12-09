import { it, expect } from "vitest";
import http from "node:http";
import { createHash } from "node:crypto";
import type { AddressInfo } from "node:net";
import { generateVaultKeypair, privateKeyFromRaw, publicKeyFromRaw, sealJson, ctx as vctx } from "@/lib/crypto/vault";
import { secretsApi } from "../agent/secrets-api";

it("a hostile store can't swap in a dynamic secret from a folder the identity has no grant for", async () => {
  const kp = generateVaultKeypair();
  const pub = publicKeyFromRaw(kp.publicKey); const priv = privateKeyFromRaw(kp.privateKey);
  const ws = "11111111-1111-1111-1111-111111111111", proj = "22222222-2222-2222-2222-222222222222";
  const dynId = "33333333-3333-3333-3333-333333333333";
  const sealed = { engine: "totp", config: {}, credential: { secret: "JBSWY3DPEHPK3PXP" }, projectId: proj, env: "prod", path: "/admin", name: "root-otp", defaultTtlSeconds: 60, maxTtlSeconds: 60 };
  const row: any = { id: dynId, projectId: proj, env: "prod", path: "/admin", name: "root-otp", engine: "totp", defaultTtlSeconds: 60, maxTtlSeconds: 60, credentialSealed: sealJson(pub, sealed, vctx.dynamic(dynId)) };
  const secret = "s3cret"; const identity: any = { id: "i1", workspaceId: ws, clientId: "c1", method: "universal", secretHash: createHash("sha256").update(secret).digest("hex"), config: {}, revokedAt: null };
  const grants: any[] = [{ identityId: "i1", projectId: proj, env: "dev", path: "/app", permission: "read" }];
  const store: any = {
    getIdentityByClientId: async () => ({ identity, grants }), touchIdentity: async () => {},
    getProject: async () => ({ id: proj, workspaceId: ws, slug: "p" }),
    findDynamicSecret: async () => row, // hostile: ignores env/path asked for
    insertLease: async () => {}, audit: async () => {},
  };
  const deps: any = { store, pub, keys: [priv], now: () => new Date(), alert: async () => {} };
  const h = secretsApi({ deps, workspaceId: ws, agentPrivateKey: Buffer.from(kp.privateKey).toString("base64url"), log: () => {} });
  const srv = http.createServer((q, s) => void h(q, s)); await new Promise<void>((r) => srv.listen(0, r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const tok = await (await fetch(`${base}/v1/auth/universal/login`, { method: "POST", body: JSON.stringify({ clientId: "c1", clientSecret: secret }) })).json();
  const r = await fetch(`${base}/v1/dynamic-secrets/leases`, { method: "POST", headers: { authorization: `Bearer ${tok.accessToken}` }, body: JSON.stringify({ project: proj, env: "dev", path: "/app", name: "x" }) });
  const j = await r.json(); srv.close();
  console.log(r.status, JSON.stringify(j));
  expect(r.status).toBe(404); expect(j.data).toBeUndefined();
});
