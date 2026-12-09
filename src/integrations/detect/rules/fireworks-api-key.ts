import type { DetectRule } from "../types";

export const fireworks: DetectRule = {
  id: "fireworks-api-key",
  providerId: "fireworks-api-key",
  service: { name: "Fireworks AI", color: "#6720FF" },
  values: [/\b(fw_[A-Za-z0-9]{20,})\b/],
  names: [/^FIREWORKS_API_KEY$/],
  connect: { url: "https://docs.fireworks.ai/api-reference/create-api-key", label: "Create a service account key", field: "apiKey" },
};
