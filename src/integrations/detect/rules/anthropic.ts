import type { DetectRule } from "../types";

export const anthropic: DetectRule = {
  id: "anthropic",
  providerId: "anthropic",
  service: { name: "Anthropic", color: "#C96442" },
  values: [/\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120})\b/],
  names: [/^ANTHROPIC_(API_)?KEY$/, /^CLAUDE_API_KEY$/],
  companions: [{ name: /^ANTHROPIC_ADMIN_KEY$/, field: "adminKey" }],
  selfConnect: { map: [{ name: /^ANTHROPIC_ADMIN_KEY$/, fields: ["adminKey"] }], note: "Your environment already has an Anthropic admin key, so Keysquid can use it to switch off old keys." },
  // [?] page path taken from the Claude Console docs navigation; verify before launch.
  connect: { url: "https://platform.claude.com/settings/admin-keys", label: "Create an admin key (optional)", field: "adminKey", scopes: "Optional: lets Keysquid switch off the old key for you. New keys are still created by you, and Keysquid reminds you when." },
  scan: { id: "anthropic", name: "Anthropic API key" },
};
