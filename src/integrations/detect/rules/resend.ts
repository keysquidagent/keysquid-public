import type { DetectRule } from "../types";

export const resend: DetectRule = {
  id: "resend",
  providerId: "resend",
  service: { name: "Resend", color: "#000000" },
  values: [/\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})\b/, /\b(re_[A-Za-z0-9_]{20,})\b/],
  names: [/^RESEND_API_KEY$/],
  selfConnect: { map: [{ name: /^RESEND_API_KEY$/, fields: ["adminKey"] }], note: "Works if this is a Full access key. Keysquid checks before saving." },
  connect: { url: "https://resend.com/api-keys", label: "Create a full-access key", field: "adminKey", scopes: "Permission: Full access. New keys Keysquid creates get sending access only." },
  scan: { id: "resend", name: "Resend API key" },
};
