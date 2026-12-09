import type { DetectRule } from "../types";

export const githubApp: DetectRule = {
  id: "github-app",
  providerId: "github-app",
  service: { name: "GitHub App", color: "#24292F", icon: "github-app" },
  names: [/^GITHUB_APP_PRIVATE_KEY$/],
  companions: [{ name: /^GITHUB_APP_ID$/, field: "appId" }, { name: /^GITHUB_(APP_)?INSTALLATION_ID$/, field: "installationId" }],
  minLength: 100,
  entropy: 4,
  advanced: true,
  connect: { url: "https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app", label: "Find your app's private key", field: "privateKey", scopes: "Installation tokens expire within the hour, so Keysquid mints fresh ones." },
};
