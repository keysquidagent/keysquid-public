import ssh2, { type Client, type ConnectConfig } from "ssh2";
import { sshFingerprint } from "@/lib/ssh-ca/keys";
import type { HostKeyMemory, PamSealed } from "@/engine/pam-types";

/**
 * Opens the agent's own SSH connection to a target with a sealed credential.
 * The target's host key must match the fingerprint sealed with the resource;
 * trust-on-first-use only when the resource explicitly allows it, and then
 * only the key the agent saw first (remembered by the agent, not Keysquid).
 */
export type { HostKeyMemory };

export function expectedHostKey(sealed: PamSealed): string | null {
  const fp = (sealed.config?.hostKey ?? "").trim();
  return fp ? (fp.startsWith("SHA256:") ? fp : `SHA256:${fp}`).replace(/=+$/, "") : null;
}

export function connectSshUpstream(resourceId: string, sealed: PamSealed, o: { memory?: HostKeyMemory; timeoutMs?: number; log?: (m: string, x?: Record<string, unknown>) => void } = {}): Promise<Client> {
  const pinned = expectedHostKey(sealed);
  const tofu = sealed.config?.tofu === "true";
  if (!pinned && !tofu) return Promise.reject(new Error("This resource has no pinned host key. Add the target's SHA256 fingerprint (ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)."));
  return new Promise((resolve, reject) => {
    const c = new ssh2.Client();
    let seen = "";
    const cfg: ConnectConfig = {
      host: sealed.host,
      port: sealed.port,
      username: sealed.username,
      readyTimeout: o.timeoutMs ?? 15_000,
      keepaliveInterval: 30_000,
      hostVerifier: (key: Buffer) => {
        seen = sshFingerprint(key);
        if (pinned) return seen === pinned;
        const known = o.memory?.get(resourceId);
        if (known) return seen === known;
        o.memory?.set(resourceId, seen);
        o.log?.("pam: trusting ssh host key on first use", { resourceId, fingerprint: seen });
        return true;
      },
    };
    if (sealed.credential.privateKey) {
      cfg.privateKey = sealed.credential.privateKey;
      if (sealed.credential.passphrase) cfg.passphrase = sealed.credential.passphrase;
    } else cfg.password = sealed.credential.password ?? "";
    c.once("ready", () => resolve(c));
    c.once("error", (e) => {
      const msg = /host.*verif|Host denied/i.test(e.message) ? `The target's host key (${seen || "unknown"}) doesn't match the pinned fingerprint. Refusing to connect.` : e.message;
      reject(new Error(msg));
    });
    c.connect(cfg);
  });
}

/** Run one command upstream, feeding `stdin`; resolves with exit code and output. */
export function execUpstream(c: Client, cmd: string, stdin = "", timeoutMs = 30_000): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("command timed out")), timeoutMs);
    c.exec(cmd, (err, ch) => {
      if (err) return clearTimeout(t), reject(err);
      let stdout = "";
      let stderr = "";
      ch.on("data", (b: Buffer) => (stdout += b.toString("utf8")));
      ch.stderr.on("data", (b: Buffer) => (stderr += b.toString("utf8")));
      ch.on("close", (code: number | null) => {
        clearTimeout(t);
        resolve({ code, stdout, stderr });
      });
      if (stdin) ch.write(stdin);
      ch.end();
    });
  });
}
