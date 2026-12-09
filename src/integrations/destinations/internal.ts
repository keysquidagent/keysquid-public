import { IntegrationError, type DestinationDefinition } from "../types";

/**
 * Keysquid's own secrets manager as a rotation target: a rotated key is written
 * into a project folder (encrypted and tagged by your agent), where apps read
 * it through the secrets API, CLI, SDKs or the Kubernetes operator. Handled
 * by the engine itself; needs a customer-hosted agent.
 */
export const keysquidSecrets: DestinationDefinition = {
  id: "keysquid-secrets",
  name: "Keysquid Secrets Manager",
  color: "#5B5BF7",
  description: "Write rotated keys into a project folder; apps read them through your agent.",
  docsUrl: "/docs#secrets",
  connectFields: [],
  targetFields: [
    { key: "project", label: "Project slug", required: true, placeholder: "backend-api" },
    { key: "env", label: "Environment", required: true, placeholder: "prod" },
    { key: "path", label: "Folder", placeholder: "/" },
  ],
  setup: ["Nothing to connect: this writes into your own Keysquid projects."],
  async validate() {
    return { account: "Keysquid" };
  },
  async setVariables() {
    throw new IntegrationError("Handled by the rotation engine.");
  },
};
