import type { DetectRule } from "../types";

export const datadog: DetectRule = {
  id: "datadog",
  providerId: "datadog",
  service: { name: "Datadog", color: "#632CA6" },
  names: [/^(DD|DATADOG)_API_KEY$/],
  companions: [{ name: /^DD_SITE$/, field: "site" }],
  minLength: 32,
  entropy: 3,
  connect: { url: "https://app.datadoghq.com/organization-settings/application-keys", label: "Create an application key", field: "appKey", scopes: "An application key with the api_keys_write scope." },
};
