import type { DetectRule } from "../types";

export const databricks: DetectRule = {
  id: "databricks-service-principal-secret",
  providerId: "databricks-service-principal-secret",
  service: { name: "Databricks", color: "#FF3621", icon: "databricks" },
  values: [/\b(dose[a-f0-9]{32,})\b/],
  names: [/^DATABRICKS_CLIENT_SECRET$/],
  companions: [{ name: /^DATABRICKS_(HOST|CLIENT_ID)$/, field: "host" }],
  minLength: 32,
  entropy: 3,
  advanced: true,
  connect: { url: "https://docs.databricks.com/en/dev-tools/auth/oauth-m2m.html", label: "Create an admin service principal", field: "clientSecret" },
};
