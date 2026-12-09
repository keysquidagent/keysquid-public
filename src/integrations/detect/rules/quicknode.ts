import type { DetectRule } from "../types";

export const quicknode: DetectRule = {
  id: "quicknode",
  providerId: "quicknode",
  service: { name: "QuickNode", color: "#0EC9A5" },
  values: [/\b(https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*\.quiknode\.pro\/[A-Za-z0-9]{20,}\/?)/],
  names: [/^QUICKNODE_(RPC_URL|TOKEN)$/],
  noHint: true,
  connect: { url: "https://www.quicknode.com/docs/admin-api/endpoint-security/v0-endpoints-id-security-tokens", label: "Create a Console API key", field: "apiKey" },
};
