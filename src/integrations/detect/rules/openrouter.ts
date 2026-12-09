import type { DetectRule } from "../types";

export const openrouter: DetectRule = {
  id: "openrouter",
  providerId: "openrouter",
  service: { name: "OpenRouter", color: "#6467F2" },
  values: [/\b(sk-or-v1-[a-f0-9]{64})\b/],
  names: [/^OPENROUTER_(API_)?KEY$/],
  connect: { url: "https://openrouter.ai/settings/management-keys", label: "Create a management key", field: "managementKey", scopes: "Management keys can create and delete keys but can't call models. Set an expiry if you like." },
  scan: { id: "openrouter", name: "OpenRouter API key" },
};
