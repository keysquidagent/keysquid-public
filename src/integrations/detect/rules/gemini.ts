import type { DetectRule } from "../types";

export const gemini: DetectRule = {
  id: "gemini",
  providerId: "gemini",
  service: { name: "Google Gemini", color: "#4285F4" },
  values: [/\b(AIza[0-9A-Za-z_-]{35})\b/],
  names: [/^GEMINI_API_KEY$/, /^GOOGLE_(GENERATIVE_AI_)?API_KEY$/],
  advanced: true,
  connect: { url: "https://docs.cloud.google.com/api-keys/docs/reference/rest/v2/projects.locations.keys/create", label: "Create a service account key", field: "serviceAccountJson", scopes: "A service account with the API Keys Admin role on the project." },
  scan: { id: "gemini", name: "Google API key" },
};
