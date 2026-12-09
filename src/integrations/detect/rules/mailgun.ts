import type { DetectRule } from "../types";

export const mailgun: DetectRule = {
  id: "mailgun",
  providerId: "mailgun",
  service: { name: "Mailgun", color: "#F06B66" },
  values: [/\b(key-[0-9a-z]{32})\b/, /\b([a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8})\b/],
  names: [/^MAILGUN_API_KEY$/],
  companions: [{ name: /^MAILGUN_DOMAIN$/, field: "domain" }],
  selfConnect: { map: [{ name: /^MAILGUN_API_KEY$/, fields: ["adminKey"] }], note: "Works if this is your primary account key or an admin-role key. Keysquid checks before saving." },
  connect: { url: "https://app.mailgun.com/settings/api_security", label: "Create an admin key", field: "adminKey", scopes: "Role: Admin." },
  scan: { id: "mailgun", name: "Mailgun API key" },
};
