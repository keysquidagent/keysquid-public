import type { DetectRule } from "../types";

export const dbt: DetectRule = {
  id: "dbt-service-token",
  providerId: "dbt-service-token",
  service: { name: "dbt Cloud", color: "#FF694B" },
  values: [/\b(dbt[cu]_[A-Za-z0-9_-]{40,})\b/],
  names: [/^DBT_CLOUD_API_TOKEN$/],
  connect: { url: "https://docs.getdbt.com/docs/dbt-cloud-apis/service-tokens", label: "Create an admin service token", field: "token" },
};
