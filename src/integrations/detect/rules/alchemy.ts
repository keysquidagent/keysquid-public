import type { DetectRule } from "../types";

export const alchemy: DetectRule = {
  id: "alchemy",
  providerId: "alchemy",
  service: { name: "Alchemy", color: "#363FF9" },
  values: [/\b(https:\/\/[a-z0-9-]+\.g\.alchemy\.com\/v2\/[A-Za-z0-9_-]{20,})/],
  names: [/^ALCHEMY_(API_KEY|RPC_URL)$/],
  minLength: 20,
  entropy: 3.5,
  noHint: true,
  connect: { url: "https://www.alchemy.com/docs/admin-api/apps/create-app", label: "Create an Admin API key", field: "accessKey", scopes: "Dashboard → Settings → Security, with App Management on." },
};
