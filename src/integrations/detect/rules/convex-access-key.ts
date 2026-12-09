import type { DetectRule } from "../types";

export const convex: DetectRule = {
  id: "convex-access-key",
  providerId: "convex-access-key",
  service: { name: "Convex", color: "#EE342F" },
  values: [/\b((?:prod|dev|preview):[a-z0-9-]+\|[A-Za-z0-9=]+)/],
  names: [/^CONVEX_DEPLOY_KEY$/],
  connect: { url: "https://docs.convex.dev/production/hosting/", label: "Create a team access token", field: "token" },
};
