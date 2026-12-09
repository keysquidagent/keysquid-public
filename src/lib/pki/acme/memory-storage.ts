/**
 * In-memory AcmeStorage — reference implementation for tests and for
 * single-process agents. Objects are deep-copied on the way in and out so
 * callers cannot mutate stored state by accident.
 */
import type { AcmeAccount, AcmeAuthorization, AcmeCertificate, AcmeChallenge, AcmeOrder, AcmeStorage } from "./types";

const clone = <T>(v: T): T => structuredClone(v);

export class MemoryAcmeStorage implements AcmeStorage {
  nonces = new Map<string, number>();
  accounts = new Map<string, AcmeAccount>();
  orders = new Map<string, AcmeOrder>();
  authzs = new Map<string, AcmeAuthorization>();
  challenges = new Map<string, AcmeChallenge>();
  certs = new Map<string, AcmeCertificate>();

  async saveNonce(n: string, expiresAt: Date) {
    this.nonces.set(n, expiresAt.getTime());
    if (this.nonces.size > 100_000) {
      const now = Date.now();
      for (const [k, exp] of this.nonces) if (exp < now) this.nonces.delete(k);
    }
  }
  async consumeNonce(n: string, now: Date) {
    const exp = this.nonces.get(n);
    this.nonces.delete(n);
    return exp !== undefined && exp >= now.getTime();
  }
  async createAccount(a: AcmeAccount) {
    this.accounts.set(a.id, clone(a));
  }
  async getAccount(id: string) {
    const a = this.accounts.get(id);
    return a ? clone(a) : null;
  }
  async findAccountByThumbprint(tp: string) {
    for (const a of this.accounts.values()) if (a.thumbprint === tp) return clone(a);
    return null;
  }
  async updateAccount(a: AcmeAccount) {
    this.accounts.set(a.id, clone(a));
  }
  async createOrder(o: AcmeOrder) {
    this.orders.set(o.id, clone(o));
  }
  async getOrder(id: string) {
    const o = this.orders.get(id);
    return o ? clone(o) : null;
  }
  async updateOrder(o: AcmeOrder) {
    this.orders.set(o.id, clone(o));
  }
  async listOrderIds(accountId: string) {
    return [...this.orders.values()].filter((o) => o.accountId === accountId).map((o) => o.id);
  }
  async createAuthorization(a: AcmeAuthorization) {
    this.authzs.set(a.id, clone(a));
  }
  async getAuthorization(id: string) {
    const a = this.authzs.get(id);
    return a ? clone(a) : null;
  }
  async updateAuthorization(a: AcmeAuthorization) {
    this.authzs.set(a.id, clone(a));
  }
  async createChallenge(c: AcmeChallenge) {
    this.challenges.set(c.id, clone(c));
  }
  async getChallenge(id: string) {
    const c = this.challenges.get(id);
    return c ? clone(c) : null;
  }
  async updateChallenge(c: AcmeChallenge) {
    this.challenges.set(c.id, clone(c));
  }
  async createCertificate(c: AcmeCertificate) {
    this.certs.set(c.id, clone(c));
  }
  async getCertificate(id: string) {
    const c = this.certs.get(id);
    return c ? clone(c) : null;
  }
  async findCertificateBySerial(serialHex: string) {
    for (const c of this.certs.values()) if (c.serialHex === serialHex) return clone(c);
    return null;
  }
  async updateCertificate(c: AcmeCertificate) {
    this.certs.set(c.id, clone(c));
  }
}
