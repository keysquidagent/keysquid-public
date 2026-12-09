import type { DetectRule } from "../types";

export const pinecone: DetectRule = {
  id: "pinecone",
  providerId: "pinecone",
  service: { name: "Pinecone", color: "#1B17F5" },
  values: [/\b(pcsk_[A-Za-z0-9_]{40,})\b/],
  names: [/^PINECONE_API_KEY$/],
  advanced: true,
  connect: { url: "https://app.pinecone.io", label: "Create a service account", field: "clientSecret", scopes: "Organization settings → Access → Service accounts." },
};
