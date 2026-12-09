import { StringDecoder } from "node:string_decoder";
import ssh2, { type AuthContext, type Client, type ClientChannel, type PseudoTtyInfo, type Server as SshServer, type ServerChannel } from "ssh2";
import { connectSshUpstream } from "../../src/lib/pam/ssh-upstream";
import { deniedBy, LineGate, maskText } from "../../src/lib/pam/policy";
import type { Admitted, PamCore } from "./runtime";
import type { Recorder } from "./recorder";

/**
 * SSH listener: `ssh -p <port> <sessionId>@<agent>` with the one-time
 * password. The agent then opens its own SSH connection to the target with
 * the sealed credential (pinned host key) and bridges shell and exec, with
 * pty. No port forwarding, agent forwarding, X11, SFTP or other subsystems.
 */
export function startSshListener(core: PamCore, o: { host: string; port: number; hostKey: string }): Promise<SshServer> {
  const server = new ssh2.Server({ hostKeys: [o.hostKey], ident: "Keysquid-PAM" }, (client, info) => {
    const ip = info.ip;
    let adm: Admitted | null = null;
    let upstream: Client | null = null;
    let rec: Recorder | null = null;
    let tracked: { touch(): void; done(): void } | null = null;
    const channels = new Set<ServerChannel>();
    let closing = false;

    const tryLogin = async (user: string, pw: string): Promise<boolean> => {
      if (core.throttled(ip)) return false;
      const local = core.sessions.verify(user, pw);
      if (!local) {
        core.failed(ip);
        core.log("pam: ssh login refused", { from: ip, user: user.slice(0, 40) });
        return false;
      }
      try {
        adm = await core.admit(local, "ssh", ip);
        upstream = await connectSshUpstream(adm.resource.id, adm.sealed, { memory: core.sessions.hostKeys, log: core.log });
        upstream.on("error", (e) => core.log("pam: upstream ssh error", { session: local.id, error: e.message }));
        upstream.on("close", () => end("target closed the connection"));
        return true;
      } catch (e) {
        core.log("pam: ssh session refused", { session: local.id, error: (e as Error).message });
        core.audit("pam.session_refused", local.resourceId, { session: local.id, error: (e as Error).message.slice(0, 300) });
        adm = null;
        return false;
      }
    };

    client.on("authentication", (ctx: AuthContext) => {
      if (ctx.method === "password") {
        void tryLogin(ctx.username, ctx.password).then((ok) => (ok ? ctx.accept() : ctx.reject(["password", "keyboard-interactive"])));
      } else if (ctx.method === "keyboard-interactive") {
        ctx.prompt([{ prompt: "Keysquid one-time password: ", echo: false }], "Keysquid privileged access", "", (answers) => {
          void tryLogin(ctx.username, answers[0] ?? "").then((ok) => (ok ? ctx.accept() : ctx.reject()));
        });
      } else ctx.reject(["password", "keyboard-interactive"]);
    });

    const end = (reason: string) => {
      if (closing) return;
      closing = true;
      for (const ch of channels) {
        try {
          ch.write(`\r\n\x1b[33m[keysquid] ${reason}\x1b[0m\r\n`);
          ch.exit(0);
          ch.end();
        } catch {
          /* already gone */
        }
      }
      rec?.notice(`\r\n[keysquid] ${reason}\r\n`);
      setTimeout(() => client.end(), 50).unref?.();
    };

    client.on("ready", () => {
      const a = adm!;
      const up = upstream!;
      rec = core.recorder(a);
      tracked = core.track(a.local, { close: end });
      const title = `${a.sealed.username}@${a.sealed.host} (${a.resource.name}) via Keysquid · ${a.local.userEmail}`;
      let headerDone = false;
      const header = (pty: PseudoTtyInfo | null) => {
        if (headerDone) return;
        headerDone = true;
        rec!.header({ width: pty?.cols ?? 80, height: pty?.rows ?? 24, title, term: pty?.term });
      };

      client.on("session", (accept) => {
        const session = accept();
        let pty: PseudoTtyInfo | null = null;
        let upCh: ClientChannel | null = null;
        session.on("pty", (ok, _no, i) => {
          pty = i;
          ok?.();
        });
        session.on("window-change", (ok, _no, i) => {
          upCh?.setWindow(i.rows, i.cols, i.height, i.width);
          ok?.();
        });
        session.on("signal", (ok, _no, i) => {
          upCh?.signal(i.name);
          ok?.();
        });
        for (const ev of ["env", "auth-agent", "x11", "sftp", "subsystem"]) session.on(ev, (_ok: unknown, no?: () => void) => no?.());

        session.on("shell", (ok, no) => {
          header(pty);
          const win = pty ? { term: pty.term, rows: pty.rows, cols: pty.cols, width: pty.width, height: pty.height } : false;
          up.shell(win, (err, ch) => {
            if (err) return no?.();
            upCh = ch;
            bridge(ok(), ch, true);
          });
        });

        session.on("exec", (ok, no, i) => {
          header(pty);
          const cmd = i.command;
          tracked!.touch();
          core.sessions.count(a.local.id, { commands: 1 });
          rec!.input(`$ ${cmd}`);
          const refused = deniedBy(a.policy, cmd);
          if (refused) {
            blocked(cmd, refused);
            const ch = ok();
            ch.stderr.write(`[keysquid] blocked by policy: ${refused}\n`);
            ch.exit(126);
            ch.end();
            return;
          }
          up.exec(cmd, pty ? { pty: { term: pty.term, rows: pty.rows, cols: pty.cols, width: pty.width, height: pty.height } } : {}, (err, ch) => {
            if (err) return no?.();
            upCh = ch;
            bridge(ok(), ch, false);
          });
        });
      });

      const blocked = (line: string, rule: string) => {
        core.sessions.count(a.local.id, { blocked: 1 });
        const note = `[keysquid] blocked by policy: ${rule}`;
        rec!.notice(`\r\n${note}\r\n`);
        core.audit("pam.command_blocked", a.resource.id, { session: a.local.id, by: a.local.userEmail, command: maskText(a.policy, line).slice(0, 500), rule: rule.slice(0, 200) });
      };

      const bridge = (ch: ServerChannel, upc: ClientChannel, interactive: boolean) => {
        channels.add(ch);
        const gate = new LineGate(() => a.policy.deny.length > 0);
        const inDec = new StringDecoder("utf8");
        const outDec = new StringDecoder("utf8");
        ch.on("data", (b: Buffer) => {
          tracked!.touch();
          if (!interactive) return upc.write(b);
          const { forward, lines } = gate.feed(inDec.write(b), (l) => deniedBy(a.policy, l));
          for (const l of lines) {
            if (l.line.trim()) core.sessions.count(a.local.id, { commands: 1 });
            rec!.input(l.secret ? "[hidden]" : l.line);
            if (l.refused) {
              ch.write(`\r\n\x1b[31m[keysquid] blocked by policy: ${l.refused}\x1b[0m\r\n`);
              blocked(l.line, l.refused);
            }
          }
          if (forward) upc.write(Buffer.from(forward, "utf8"));
        });
        ch.on("eof", () => upc.end());
        upc.on("data", (b: Buffer) => {
          core.sessions.count(a.local.id, { bytes: b.length });
          gate.observeOutput(outDec.write(b));
          rec!.output(b);
          ch.write(b);
        });
        upc.stderr.on("data", (b: Buffer) => {
          core.sessions.count(a.local.id, { bytes: b.length });
          rec!.output(b);
          ch.stderr.write(b);
        });
        upc.on("exit", (code: number | null, signal?: string) => {
          try {
            if (typeof code === "number") ch.exit(code);
            else if (signal) ch.exit(signal.replace(/^SIG/, ""), false, "");
          } catch {
            /* closed */
          }
        });
        upc.on("close", () => {
          channels.delete(ch);
          ch.end();
        });
        ch.on("close", () => {
          channels.delete(ch);
          upc.close();
        });
      };

      client.on("tcpip", (_ok, no) => no());
      client.on("openssh.streamlocal", (_ok: unknown, no: () => void) => no());
      client.on("request", (_ok, no) => no?.());
    });

    const cleanup = () => {
      upstream?.end();
      const r = rec;
      rec = null;
      tracked?.done();
      tracked = null;
      void r?.close();
    };
    client.on("close", cleanup);
    client.on("error", (e) => core.log("pam: ssh client error", { from: ip, error: e.message }));
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(o.port, o.host, () => {
      server.off("error", reject);
      resolve(server);
    });
  });
}
