import type { DetectRule } from "../types";

/** LinkedIn app client secret (automatic rotation through LinkedIn's secret-management API). */
export const linkedin: DetectRule = {
  id: "linkedin",
  providerId: "linkedin-app-auto",
  service: { name: "LinkedIn", color: "#0A66C2", icon: "linkedin-app-auto" },
  names: [/^LINKEDIN_(CLIENT_)?SECRET$/],
  companions: [{ name: /^LINKEDIN_CLIENT_ID$/, field: "clientId" }],
  selfConnect: { map: [{ name: /^LINKEDIN_(CLIENT_)?SECRET$/, fields: ["clientSecret"] }], config: [{ name: /^LINKEDIN_CLIENT_ID$/, field: "clientId" }], note: "Needs LinkedIn's client credentials access for the app. Keysquid checks before saving." },
  connect: { url: "https://www.linkedin.com/developers/apps", label: "Open your LinkedIn app (Auth tab)", field: "clientSecret" },
  minLength: 12,
};

/** X app-only Bearer token (automatic: retire and re-issue through X's OAuth 2 endpoints). */
export const xBearer: DetectRule = {
  id: "x-bearer",
  providerId: "x-bearer",
  service: { name: "X", color: "#000000", icon: "x-bearer" },
  values: [/\b(AAAAAAAAAAAAAAAAAAAAA[A-Za-z0-9%]{40,})\b/],
  names: [/^(X|TWITTER)_BEARER(_TOKEN)?$/],
  connect: { url: "https://developer.x.com/en/portal/dashboard", label: "Open Keys and tokens", field: "apiKey", scopes: "Paste the API key and API key secret; Keysquid uses them only to get Bearer tokens." },
  scan: { id: "x-bearer", name: "X Bearer token" },
};
