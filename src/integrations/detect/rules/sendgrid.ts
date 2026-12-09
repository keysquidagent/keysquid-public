import type { DetectRule } from "../types";

export const sendgrid: DetectRule = {
  id: "sendgrid",
  providerId: "sendgrid",
  service: { name: "SendGrid", color: "#1A82E2" },
  values: [/\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/],
  names: [/^SENDGRID_API_KEY$/],
  selfConnect: { map: [{ name: /^SENDGRID_API_KEY$/, fields: ["adminKey"] }], note: "Works if this key has the API Keys permission (Full Access keys do). Keysquid checks before saving." },
  connect: { url: "https://app.sendgrid.com/settings/api_keys", label: "Create a key-management key", field: "adminKey", scopes: "Restricted access with API Keys: Full Access." },
  scan: { id: "sendgrid", name: "SendGrid API key" },
};
