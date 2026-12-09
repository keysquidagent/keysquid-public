import type { DetectRule } from "../types";

export const azure: DetectRule = {
  id: "azure-client-secret",
  providerId: "azure-client-secret",
  service: { name: "Microsoft Entra ID", color: "#0078D4" },
  values: [/\b([A-Za-z0-9_~.-]{3}8Q~[A-Za-z0-9_~.-]{31,34})(?![A-Za-z0-9_~.-])/],
  names: [/^AZURE_CLIENT_SECRET$/],
  companions: [{ name: /^AZURE_(CLIENT_ID|TENANT_ID)$/, field: "tenantId" }],
  minLength: 30,
  entropy: 3.5,
  advanced: true,
  connect: { url: "https://learn.microsoft.com/entra/identity-platform/quickstart-register-app", label: "Register a rotator app", field: "clientSecret" },
};
