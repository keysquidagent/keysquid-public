import type { DetectRule } from "../types";

export const openai: DetectRule = {
  id: "openai",
  providerId: "openai",
  service: { name: "OpenAI", color: "#10A37F" },
  values: [/\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,200}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b/, /\b(sk-[A-Za-z0-9]{48})\b/],
  names: [/^OPENAI_(API_)?KEY$/],
  companions: [{ name: /^OPENAI_ADMIN_KEY$/, field: "adminKey" }, { name: /^OPENAI_PROJECT_ID$/, field: "projectId" }, { name: /^OPENAI_ORG(ANIZATION)?(_ID)?$/, field: "organization" }],
  selfConnect: { map: [{ name: /^OPENAI_ADMIN_KEY$/, fields: ["adminKey"] }], note: "Your environment already has an OpenAI admin key, so Keysquid can use it as the connection." },
  connect: { url: "https://platform.openai.com/settings/organization/admin-keys", label: "Create an admin key", field: "adminKey", scopes: "Admin keys can manage project keys but can't call models. Only organization owners can create one." },
  scan: { id: "openai", name: "OpenAI API key" },
};
