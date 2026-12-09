import { describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { generateVaultKeypair, privateKeyFromRaw, publicKeyFromRaw, sealJson } from "@/lib/crypto/vault";
import { authHeaders, hostMatches, parseServiceConfig, ruleAllows, underPrefix, vaultCtx, type VaultState } from "@/engine/vault-types";
import type { EngineDeps } from "@/engine/deps";
import { createVault } from "../agent/vault";

describe("Agent Vault rules", () => {
  it("matches hosts exactly or one wildcard level", () => {
    expect(hostMatches("api.github.com", "api.github.com")).toBe(true);
    expect(hostMatches("api.github.com", "API.GitHub.com.")).toBe(true);
    expect(hostMatches("api.github.com", "evil-api.github.com")).toBe(false);
    expect(hostMatches("*.example.com", "a.example.com")).toBe(true);
    expect(hostMatches("*.example.com", "a.b.example.com")).toBe(false);
    expect(hostMatches("*.example.com", "example.com")).toBe(false);
    expect(hostMatches("*.example.com", "aexample.com")).toBe(false);
  });
  it("keeps paths inside the prefix on segment boundaries", () => {
    expect(underPrefix("/mcp", "/mcp")).toBe(true);
    expect(underPrefix("/mcp", "/mcp/tools")).toBe(true);
    expect(underPrefix("/mcp", "/mcp?x=1")).toBe(true);
    expect(underPrefix("/mcp", "/mcpx")).toBe(false);
    expect(underPrefix(undefined, "/anything")).toBe(true);
  });
  it("applies METHOD /path rules", () => {
    const rules = ["GET /repos/*", "POST /repos/acme/api/pulls"];
    expect(ruleAllows(rules, "GET", "/repos/acme/api?per_page=5")).toBe(true);
    expect(ruleAllows(rules, "DELETE", "/repos/acme/api")).toBe(false);
    expect(ruleAllows(rules, "POST", "/repos/acme/api/pulls")).toBe(true);
    expect(ruleAllows(rules, "POST", "/repos/acme/api/pulls/1/merge")).toBe(false);
    expect(ruleAllows([], "DELETE", "/x")).toBe(true);
  });
  it("validates sealed configs strictly", () => {
    expect(() => parseServiceConfig({ host: "localhost", auth: { type: "bearer" }, credential: "x" })).toThrow();
    expect(() => parseServiceConfig({ host: "api.x.com", auth: { type: "header", header: "Host" }, credential: "x" })).toThrow();
    expect(() => parseServiceConfig({ host: "api.x.com", auth: { type: "bearer" }, credential: "a\r\nX-Evil: 1" })).toThrow();
    expect(() => parseServiceConfig({ host: "api.x.com", pathPrefix: "/a/../b", auth: { type: "bearer" }, credential: "x" })).toThrow();
    const c = parseServiceConfig({ host: "API.x.com", auth: { type: "header", header: "x-api-key" }, credential: "sk" });
    expect(c.host).toBe("api.x.com");
    expect(authHeaders(c)).toEqual({ "x-api-key": "sk" });
    expect(authHeaders(parseServiceConfig({ host: "a.b.com", auth: { type: "basic", username: "api" }, credential: "pw" }))).toEqual({ authorization: `Basic ${Buffer.from("api:pw").toString("base64")}` });
  });
});

describe("Agent Vault sessions", () => {
  const kp = generateVaultKeypair();
  const priv = privateKeyFromRaw(kp.privateKey);
  const pub = publicKeyFromRaw(kp.publicKey);
  const ws = randomUUID();
  const svcId = randomUUID();
  const bundleId = randomUUID();
  const identityId = randomUUID();
  const state = (): VaultState => ({
    services: [{ id: svcId, workspaceId: ws, name: "github", kind: "http", host: "api.github.com", envVar: "GITHUB_TOKEN", configSealed: sealJson(pub, { host: "api.github.com", auth: { type: "bearer" }, credential: "ghp_real" }, vaultCtx(svcId)), approval: null }],
    bundles: [{ id: bundleId, workspaceId: ws, name: "code-review", serviceIds: [svcId], identityIds: [identityId], strict: false, maxTtlMinutes: 60, approval: null }],
    sessions: [],
  });
  function setup() {
    const calls: { op: string; args: unknown[] }[] = [];
    const deps = { keys: [priv], pub } as unknown as EngineDeps;
    const vault = createVault({
      deps,
      call: async (op, args) => {
        calls.push({ op, args });
        return op === "vaultState" ? state() : { ok: true };
      },
      workspaceId: ws,
      agentPrivateKey: kp.privateKey,
      dataDir: mkdtempSync(join(tmpdir(), "kwv-")),
      publicUrl: "http://agent:8788",
      log: () => {},
    });
    vault._internal.setCa({ certPem: "CA", keyPem: "KEY" });
    return { vault, calls };
  }
  const identity = { id: identityId, name: "ci" } as never;

  it("mints a session only for a granted identity, capped to the bundle", async () => {
    const { vault, calls } = setup();
    const g = await vault.createForIdentity(identity, { bundle: "code-review", ttlMinutes: 600 });
    expect(g.token).toMatch(/^kwv_/);
    expect(new Date(g.expiresAt).getTime() - Date.now()).toBeLessThanOrEqual(60 * 60_000 + 1000);
    expect(g.env).toEqual({ GITHUB_TOKEN: "kw-vault-placeholder-github" });
    expect(JSON.stringify(g)).not.toContain("ghp_real");
    expect(calls.some((c) => c.op === "vaultSessionOpened")).toBe(true);
    await expect(vault.createForIdentity({ id: randomUUID(), name: "other" } as never, { bundle: "code-review" })).rejects.toThrow(/isn't granted/);
  });

  it("accepts only its own, unexpired, unrevoked tokens", async () => {
    const { vault } = setup();
    const g = await vault.createForIdentity(identity, { bundle: "code-review" });
    expect(vault._internal.sessionFor(g.token)?.bundle.name).toBe("code-review");
    // Tampered MAC, or a token for a session the agent never minted, is refused.
    expect(vault._internal.sessionFor(g.token.slice(0, -2) + "AA")).toBeNull();
    expect(vault._internal.sessionFor(`kwv_${randomUUID()}.${Math.floor(Date.now() / 1000) + 600}.${"A".repeat(43)}`)).toBeNull();
    await vault.revoke(identity, g.sessionId);
    expect(vault._internal.sessionFor(g.token)).toBeNull();
  });

  it("a token minted by another agent key doesn't work here", async () => {
    const a = setup();
    const g = await a.vault.createForIdentity(identity, { bundle: "code-review" });
    const other = generateVaultKeypair();
    const b = createVault({ deps: { keys: [privateKeyFromRaw(other.privateKey)], pub: publicKeyFromRaw(other.publicKey) } as unknown as EngineDeps, call: async () => state(), workspaceId: ws, agentPrivateKey: other.privateKey, dataDir: mkdtempSync(join(tmpdir(), "kwv-")), publicUrl: "x", log: () => {} });
    await b.refresh();
    b._internal.minted.set(g.sessionId, a.vault._internal.minted.get(g.sessionId)!);
    expect(b._internal.sessionFor(g.token)).toBeNull();
  });
});
