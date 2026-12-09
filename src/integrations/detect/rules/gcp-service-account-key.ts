import type { DetectRule } from "../types";

export const gcpServiceAccountKey: DetectRule = {
  id: "gcp-service-account-key",
  providerId: "gcp-service-account-key",
  service: { name: "Google Cloud", color: "#4285F4" },
  values: [/(\{[\s\S]*"type"\s*:\s*"service_account"[\s\S]*\})/],
  names: [/^(GOOGLE_APPLICATION_CREDENTIALS_JSON|GCP_SA_KEY|GOOGLE_CREDENTIALS)$/],
  minLength: 200,
  entropy: 4,
  noHint: true,
  advanced: true,
  connect: { url: "https://cloud.google.com/iam/docs/keys-create-delete", label: "Create a rotator service account key", field: "serviceAccountJson" },
};
