import { httpJson } from "./http";
import { MAX_JWT_LENGTH } from "./jwt-core";
import type { KubernetesAuthConfig, KubernetesLoginPayload, Verified, VerifyDeps } from "./types";
import { fail, matchesAny, requireString, toList } from "./util";

type TokenReviewResponse = {
  status?: {
    authenticated?: boolean;
    error?: string;
    audiences?: string[];
    user?: { username?: string; uid?: string; groups?: string[]; extra?: Record<string, string[]> };
  };
};

const SA_PREFIX = "system:serviceaccount:";
const DNS_LABEL = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;

function apiBase(host: string): string {
  let u: URL;
  try {
    u = new URL(host.includes("://") ? host : `https://${host}`);
  } catch {
    return fail("bad_config", "invalid kubernetesHost");
  }
  if (u.protocol !== "https:") fail("bad_config", "kubernetesHost must use https");
  return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}`;
}

export async function verifyKubernetes(
  config: KubernetesAuthConfig,
  payload: KubernetesLoginPayload,
  deps: VerifyDeps = {}
): Promise<Verified> {
  const jwt = requireString(payload?.jwt, "jwt", MAX_JWT_LENGTH).trim();
  // Shape check only (the cluster is the authority), and it rejects junk before we call out.
  if (jwt.split(".").length !== 3) fail("invalid_token", "malformed service account JWT");
  if (!config?.kubernetesHost) fail("bad_config", "kubernetesHost required");
  const base = apiBase(config.kubernetesHost);
  const reviewer = config.tokenReviewerJwt?.trim() || jwt;
  const body = {
    apiVersion: "authentication.k8s.io/v1",
    kind: "TokenReview",
    spec: { token: jwt, ...(config.allowedAudience ? { audiences: [config.allowedAudience] } : {}) },
  };
  const { status, json } = await httpJson<TokenReviewResponse>(
    `${base}/apis/authentication.k8s.io/v1/tokenreviews`,
    {
      method: "POST",
      headers: { authorization: `Bearer ${reviewer}`, "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify(body),
      ca: config.caCert || undefined,
      maxBytes: 64 * 1024,
    },
    deps
  );
  if (status === 401 || status === 403) fail("upstream_denied", `TokenReview rejected by API server (status ${status})`);
  if (status !== 200 && status !== 201) fail("upstream_error", `TokenReview failed (status ${status})`);
  const st = json?.status;
  if (!st || st.authenticated !== true) fail("invalid_token", "Kubernetes token not authenticated");

  const username = st!.user?.username ?? "";
  if (!username.startsWith(SA_PREFIX)) fail("invalid_token", "token is not a service account token");
  const rest = username.slice(SA_PREFIX.length).split(":");
  if (rest.length !== 2) fail("invalid_token", "unexpected service account username");
  const [namespace, name] = rest as [string, string];
  if (!DNS_LABEL.test(namespace) || !DNS_LABEL.test(name)) fail("invalid_token", "unexpected service account username");

  const namespaces = toList(config.allowedNamespaces);
  if (namespaces.length && !matchesAny(namespaces, namespace)) fail("namespace_not_allowed", "Kubernetes namespace not allowed");
  const names = toList(config.allowedNames);
  if (names.length && !matchesAny(names, name)) fail("name_not_allowed", "Kubernetes service account not allowed");
  if (config.allowedAudience) {
    const auds = Array.isArray(st!.audiences) ? st!.audiences : [];
    if (!auds.includes(config.allowedAudience)) fail("bad_audience", "Kubernetes token audience not allowed");
  }

  const claims: Record<string, string> = { namespace, serviceAccountName: name, username };
  if (st!.user?.uid) claims.uid = st!.user.uid;
  const podName = st!.user?.extra?.["authentication.kubernetes.io/pod-name"]?.[0];
  if (podName) claims.podName = podName;
  return { method: "kubernetes", subject: username, claims };
}
