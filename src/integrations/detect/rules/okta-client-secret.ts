import type { DetectRule } from "../types";

export const okta: DetectRule = {
  id: "okta-client-secret",
  providerId: "okta-client-secret",
  service: { name: "Okta", color: "#007DC1" },
  names: [/^OKTA_CLIENT_SECRET$/],
  companions: [{ name: /^OKTA_(CLIENT_ID|DOMAIN|ORG_URL|ISSUER)$/, field: "domain" }],
  minLength: 32,
  entropy: 3.5,
  advanced: true,
  connect: { url: "https://developer.okta.com/docs/guides/create-an-api-token/main/", label: "Create an API token", field: "apiToken" },
};
