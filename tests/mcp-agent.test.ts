import { expect, it } from "vitest";
import http from "node:http";
import { createHash, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { namesOnly, secretsApi } from "../agent/secrets-api";

/** An identity made for an AI assistant can't read values from the agent, even with valid credentials and grants. */
it("names-only identities (Connect your AI) get no values from the agent", async () => {
  const ws = "11111111-1111-4111-8111-111111111111";
  const proj = "22222222-2222-4222-8222-222222222222";
  const secret = "s3cret-client-secret";
  const mk = (id: string, valueAccess?: string): any => ({ id, workspaceId: ws, clientId: `c-${id}`, name: id, method: "universal", secretHash: createHash("sha256").update(secret).digest("hex"), config: valueAccess ? { valueAccess } : {}, revokedAt: null });
  const ids: Record<string, any> = { "c-ai": mk("ai", "none"), "c-app": mk("app"), "c-run": mk("run", "run") };
  let resolved = 0;
  const store: any = {
    getIdentityByClientId: async (c: string) => (ids[c] ? { identity: ids[c], grants: [{ identityId: ids[c].id, projectId: proj, env: "*", path: "/**", permission: "write" }] } : null),
    touchIdentity: async () => {},
    getProject: async () => ({ id: proj, workspaceId: ws, slug: "api" }),
    listEnvironments: async () => [{ slug: "dev", projectId: proj }],
    listKvSecrets: async () => {
      resolved++;
      return [];
    },
    listValidationRules: async () => [],
    audit: async () => {},
  };
  const h = secretsApi({ deps: { store, now: () => new Date(), alert: async () => {} } as any, workspaceId: ws, agentPrivateKey: randomBytes(32).toString("base64url"), log: () => {} });
  const srv = http.createServer((q, s) => void h(q, s));
  await new Promise<void>((r) => srv.listen(0, r));
  const base = `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
  const login = async (c: string) => (await (await fetch(`${base}/v1/auth/universal/login`, { method: "POST", body: JSON.stringify({ clientId: c, clientSecret: secret }) })).json()).accessToken as string;
  try {
    const ai = await login("c-ai");
    for (const path of ["/v1/secrets?project=api&env=dev", "/v1/secrets/STRIPE_SECRET_KEY?project=api&env=dev", "/v1/secrets?project=api&env=dev&format=dotenv"]) {
      const r = await fetch(base + path, { headers: { authorization: `Bearer ${ai}` } });
      expect(r.status).toBe(403);
      expect(await r.text()).toMatch(/names-only/);
    }
    const lease = await fetch(`${base}/v1/dynamic-secrets/leases`, { method: "POST", headers: { authorization: `Bearer ${ai}` }, body: JSON.stringify({ project: "api", env: "dev", name: "db" }) });
    expect(lease.status).toBe(403);
    expect(resolved).toBe(0);
    // Ordinary identities (and AI identities allowed to run commands with secrets) still read.
    for (const c of ["c-app", "c-run"]) {
      const r = await fetch(`${base}/v1/secrets?project=api&env=dev`, { headers: { authorization: `Bearer ${await login(c)}` } });
      expect(r.status).not.toBe(403);
    }
  } finally {
    srv.close();
  }
  expect(namesOnly({ config: { valueAccess: "none" } })).toBe(true);
  expect(namesOnly({ config: {} })).toBe(false);
});
