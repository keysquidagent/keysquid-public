import type { DetectRule } from "../types";

export const litellm: DetectRule = {
  id: "litellm-api-key",
  providerId: "litellm-api-key",
  service: { name: "LiteLLM", color: "#1E293B" },
  // Values look like OpenAI's, so only the name decides.
  names: [/^LITELLM_(API|MASTER)_KEY$/],
  minLength: 16,
  entropy: 3,
  connect: { url: "https://docs.litellm.ai/docs/proxy/virtual_keys", label: "Use your proxy's master key", field: "masterKey" },
};
