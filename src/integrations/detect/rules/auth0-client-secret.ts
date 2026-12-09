import type { DetectRule } from "../types";

export const auth0: DetectRule = {
  id: "auth0-client-secret",
  providerId: "auth0-client-secret",
  service: { name: "Auth0", color: "#EB5424" },
  names: [/^AUTH0_CLIENT_SECRET$/],
  companions: [{ name: /^AUTH0_(CLIENT_ID|DOMAIN|ISSUER_BASE_URL)$/, field: "domain" }],
  minLength: 32,
  entropy: 3.5,
  advanced: true,
  connect: { url: "https://auth0.com/docs/get-started/auth0-overview/create-applications/machine-to-machine-apps", label: "Create a machine-to-machine app", field: "clientSecret" },
};
