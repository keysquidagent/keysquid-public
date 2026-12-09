import { createHash, createHmac, pbkdf2Sync, randomBytes } from "node:crypto";
import postgres from "postgres";
import type { PamSealed } from "@/engine/pam-types";
import { randomString } from "@/lib/dynamic/util";
import { connectSshUpstream, execUpstream, type HostKeyMemory } from "./ssh-upstream";

/**
 * Change a PAM account's password on its target, using the sealed (current)
 * credential. Values are never interpolated unquoted: SQL uses a quoted
 * identifier plus a SCRAM verifier or a bound parameter, SSH feeds chpasswd
 * on stdin.
 */

export function generatePamPassword(): string {
  for (;;) {
    const p = randomString(32);
    if (/^[A-Za-z]/.test(p) && /[A-Z]/.test(p) && /[a-z]/.test(p) && /[0-9]/.test(p)) return p;
  }
}

export const quoteIdent = (s: string) => `"${s.replace(/"/g, '""')}"`;
export const quoteLiteral = (s: string) => `'${s.replace(/'/g, "''")}'`;

/** A Postgres SCRAM-SHA-256 verifier, so the plaintext never reaches the server (or its logs). */
export function scramVerifier(password: string, iterations = 4096): string {
  const salt = randomBytes(16);
  const salted = pbkdf2Sync(password.normalize("NFKC"), salt, iterations, 32, "sha256");
  const clientKey = createHmac("sha256", salted).update("Client Key").digest();
  const storedKey = createHash("sha256").update(clientKey).digest();
  const serverKey = createHmac("sha256", salted).update("Server Key").digest();
  return `SCRAM-SHA-256$${iterations}:${salt.toString("base64")}$${storedKey.toString("base64")}:${serverKey.toString("base64")}`;
}

export function pgSsl(sealed: PamSealed): false | { rejectUnauthorized: boolean; ca?: string; servername?: string } {
  const mode = sealed.config?.tls ?? "verify-full";
  if (mode === "disable") return false;
  return { rejectUnauthorized: mode === "verify-full", ...(sealed.config?.ca ? { ca: sealed.config.ca } : {}), servername: sealed.host };
}

export async function changePassword(sealed: PamSealed, next: string, o: { memory?: HostKeyMemory; resourceId?: string } = {}): Promise<void> {
  if (!/^[A-Za-z0-9]{16,}$/.test(next)) throw new Error("refusing an unexpected password shape");
  switch (sealed.kind) {
    case "postgres": {
      const sql = postgres({ host: sealed.host, port: sealed.port, user: sealed.username, password: sealed.credential.password, database: sealed.config?.database || "postgres", ssl: pgSsl(sealed) as never, max: 1, connect_timeout: 15, prepare: false, onnotice: () => {} });
      try {
        await sql.unsafe(`ALTER ROLE ${quoteIdent(sealed.username)} WITH PASSWORD ${quoteLiteral(scramVerifier(next))}`);
      } finally {
        await sql.end({ timeout: 5 }).catch(() => {});
      }
      return;
    }
    case "mysql": {
      const mysql = await import("mysql2/promise");
      const mode = sealed.config?.tls ?? "verify-full";
      const conn = await mysql.createConnection({
        host: sealed.host,
        port: sealed.port,
        user: sealed.username,
        password: sealed.credential.password,
        database: sealed.config?.database || undefined,
        ssl: mode === "disable" ? undefined : { rejectUnauthorized: mode === "verify-full", ...(sealed.config?.ca ? { ca: sealed.config.ca } : {}) },
        connectTimeout: 15_000,
      });
      try {
        // Bound parameter (escaped by the driver); CURRENT_USER() so no identifier is interpolated.
        await conn.query("ALTER USER CURRENT_USER() IDENTIFIED BY ?", [next]);
      } finally {
        await conn.end().catch(() => {});
      }
      return;
    }
    case "ssh": {
      if (!/^[a-z_][a-z0-9_.-]{0,31}\$?$/i.test(sealed.username)) throw new Error("This username can't be rotated safely.");
      const c = await connectSshUpstream(o.resourceId ?? "", sealed, { memory: o.memory });
      try {
        const viaSudo = sealed.config?.rotate === "sudo-chpasswd";
        const cmd = viaSudo ? "sudo -S -p '' chpasswd" : "chpasswd";
        const stdin = `${viaSudo ? `${sealed.credential.password ?? ""}\n` : ""}${sealed.username}:${next}\n`;
        const r = await execUpstream(c, cmd, stdin);
        if (r.code !== 0) throw new Error(`chpasswd exited with ${r.code}: ${(r.stderr || r.stdout).trim().slice(0, 200) || "no output"}${viaSudo ? "" : " (the account needs rights to run chpasswd; or set rotation to sudo-chpasswd)"}`);
      } finally {
        c.end();
      }
      return;
    }
  }
}
