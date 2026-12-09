import type { DetectRule } from "../types";

// [?] "api_tokens" is the probable short key for User → API Tokens → Edit; unknown keys are silently dropped by the dashboard.
const groups = encodeURIComponent(JSON.stringify([{ key: "api_tokens", type: "edit" }]));

export const cloudflare: DetectRule = {
  id: "cloudflare",
  providerId: "cloudflare",
  service: { name: "Cloudflare", color: "#F38020" },
  values: [/\b(cf(?:ut|at|k)_[A-Za-z0-9]{40,})\b/],
  names: [/^(CLOUDFLARE|CF)_API_TOKEN$/],
  companions: [{ name: /^(CLOUDFLARE|CF)_ACCOUNT_ID$/, field: "accountId" }],
  minLength: 40,
  entropy: 4,
  // The app's own token is read by the agent so new tokens copy its permissions (no ID to look up).
  prefill: [{ name: /^(CLOUDFLARE|CF)_API_TOKEN$/, field: "sourceToken" }],
  advanced: true,
  connect: { url: `https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=${groups}&accountId=*&zoneId=all&name=Keysquid`, label: "Create a token-management token", field: "token", scopes: "Prefilled with API Tokens: Edit. Check the permission is listed before you create it." },
};
