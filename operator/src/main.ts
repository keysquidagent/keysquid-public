/**
 * keysquid-operator: syncs Keysquid secrets into Kubernetes Secrets.
 *
 * Environment:
 *   KEYSQUID_OPERATOR_WATCH_NAMESPACES       comma-separated namespaces to watch (default: all)
 *   KEYSQUID_OPERATOR_TOKEN_AUDIENCE          audience for minted service-account tokens (default "keysquid")
 *   KEYSQUID_OPERATOR_TOKEN_TTL_SECONDS       lifetime of minted tokens (default 600)
 *   KEYSQUID_OPERATOR_ALLOW_CROSS_NAMESPACE   "true" to let CRs read credentials / write Secrets in other namespaces
 *   KEYSQUID_OPERATOR_ALLOWED_AGENT_URLS      comma-separated URL prefixes spec.agentUrl must start with (default: any)
 *   KEYSQUID_OPERATOR_DEFAULT_RESYNC_SECONDS  default resync interval (default 60)
 *   KEYSQUID_OPERATOR_CONCURRENCY             parallel reconciles (default 4)
 *   KEYSQUID_OPERATOR_HEALTH_PORT             /healthz and /readyz (default 8081)
 *   KEYSQUID_OPERATOR_LOG_LEVEL               info | warn | error (default info)
 * Trust a private CA for the agent with NODE_EXTRA_CA_CERTS.
 */
import { createServer } from "node:http";
import { Controller } from "./controller.js";
import { InClusterKube } from "./kube.js";
import { agentClientFactory, reconcile, type Logger } from "./reconcile.js";
import { defaultConfig, type OperatorConfig } from "./types.js";

const LEVELS = { info: 0, warn: 1, error: 2 } as const;
const minLevel = LEVELS[(process.env.KEYSQUID_OPERATOR_LOG_LEVEL ?? "info") as keyof typeof LEVELS] ?? 0;
const emit = (level: keyof typeof LEVELS) => (msg: string, meta: Record<string, unknown> = {}) => {
  if (LEVELS[level] < minLevel) return;
  (level === "error" ? process.stderr : process.stdout).write(JSON.stringify({ time: new Date().toISOString(), level, msg, ...meta }) + "\n");
};
const log: Logger = { info: emit("info"), warn: emit("warn"), error: emit("error") };

const list = (v: string | undefined) => (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
const config: OperatorConfig = {
  ...defaultConfig,
  tokenAudience: process.env.KEYSQUID_OPERATOR_TOKEN_AUDIENCE || defaultConfig.tokenAudience,
  tokenExpirationSeconds: Math.max(600, Number(process.env.KEYSQUID_OPERATOR_TOKEN_TTL_SECONDS) || defaultConfig.tokenExpirationSeconds),
  allowCrossNamespace: process.env.KEYSQUID_OPERATOR_ALLOW_CROSS_NAMESPACE === "true",
  allowedAgentUrls: list(process.env.KEYSQUID_OPERATOR_ALLOWED_AGENT_URLS),
  defaultResyncSeconds: Number(process.env.KEYSQUID_OPERATOR_DEFAULT_RESYNC_SECONDS) || defaultConfig.defaultResyncSeconds,
};

const kube = new InClusterKube();
const clients = agentClientFactory(kube, config, log);
const controller = new Controller({
  kube,
  log,
  namespaces: list(process.env.KEYSQUID_OPERATOR_WATCH_NAMESPACES),
  concurrency: Number(process.env.KEYSQUID_OPERATOR_CONCURRENCY) || 4,
  reconcile: (cr) => reconcile(cr, { kube, config, log, sourceFor: clients.sourceFor }),
  onDelete: (cr) => clients.forget(cr.metadata.uid ?? `${cr.metadata.namespace}/${cr.metadata.name}`),
});

const health = createServer((req, res) => {
  const ok = req.url === "/healthz" || (req.url === "/readyz" && controller.ready);
  res.writeHead(ok ? 200 : 503, { "content-type": "text/plain" }).end(ok ? "ok" : "not ready");
});
health.listen(Number(process.env.KEYSQUID_OPERATOR_HEALTH_PORT ?? 8081), "0.0.0.0");

const ac = new AbortController();
for (const sig of ["SIGTERM", "SIGINT"] as const)
  process.on(sig, () => {
    log.info("shutting down", { signal: sig });
    ac.abort();
    health.close();
  });

log.info("keysquid-operator starting", { namespaces: list(process.env.KEYSQUID_OPERATOR_WATCH_NAMESPACES), audience: config.tokenAudience, crossNamespace: config.allowCrossNamespace });
controller.run(ac.signal).then(
  () => process.exit(0),
  (e: unknown) => {
    log.error("controller crashed", { error: (e as Error).message });
    process.exit(1);
  },
);
