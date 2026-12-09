import type { DetectRule } from "../types";

export const salesforce: DetectRule = {
  id: "salesforce",
  providerId: "salesforce",
  service: { name: "Salesforce", color: "#00A1E0" },
  names: [/^(SALESFORCE|SF)_CLIENT_SECRET$/],
  companions: [{ name: /^(SALESFORCE|SF)_(CLIENT_ID|INSTANCE_URL|LOGIN_URL)$/, field: "instanceUrl" }],
  minLength: 32,
  entropy: 3.5,
  advanced: true,
  connect: { url: "https://help.salesforce.com/s/articleView?id=sf.connected_app_create.htm", label: "Open your connected app", field: "consumerSecret" },
};
