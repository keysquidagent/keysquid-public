import type { DetectRule } from "../types";

export const twilio: DetectRule = {
  id: "twilio",
  providerId: "twilio",
  service: { name: "Twilio", color: "#F22F46" },
  values: [/\b(SK[0-9a-fA-F]{32})\b/],
  names: [/^TWILIO_(API_KEY|API_SECRET|AUTH_TOKEN)$/],
  outputs: [{ name: /SECRET|AUTH_TOKEN/, output: "secret" }, { name: /API_KEY$/, output: "sid" }],
  companions: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
  minLength: 32,
  entropy: 3,
  // The auth token can manage API keys, so an app that has it can connect itself.
  selfConnect: {
    map: [
      { name: /^TWILIO_ACCOUNT_SID$/, fields: ["username"] },
      { name: /^TWILIO_AUTH_TOKEN$/, fields: ["password"] },
    ],
    config: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
    note: "Your app's Account SID and auth token can manage API keys, so Keysquid can use them as the connection.",
  },
  prefill: [{ name: /^TWILIO_ACCOUNT_SID$/, field: "accountSid" }],
  advanced: true,
  connect: { url: "https://1console.twilio.com/go?to=/account/__account__/settings/us1/api-keys/list", label: "Create a Main API key", field: "username", scopes: "Only Main keys can manage other keys." },
  scan: { id: "twilio", name: "Twilio API key" },
};
