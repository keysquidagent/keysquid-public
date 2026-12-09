import type { DetectRule } from "../types";

export const datadogApplicationKey: DetectRule = {
  id: "datadog-application-key",
  providerId: "datadog-application-key",
  service: { name: "Datadog", color: "#632CA6", icon: "datadog" },
  names: [/^(DD|DATADOG)_APP(LICATION)?_KEY$/],
  minLength: 40,
  entropy: 3,
  connect: { url: "https://app.datadoghq.com/organization-settings/service-accounts", label: "Open service accounts", field: "appKey" },
};
