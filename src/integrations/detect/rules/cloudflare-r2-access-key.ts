import type { DetectRule } from "../types";

export const cloudflareR2: DetectRule = {
  id: "cloudflare-r2-access-key",
  providerId: "cloudflare-r2-access-key",
  service: { name: "Cloudflare R2", color: "#F38020" },
  names: [/^R2_(ACCESS_KEY_ID|SECRET_ACCESS_KEY)$/],
  outputs: [{ name: /SECRET/, output: "secretAccessKey" }, { name: /ACCESS_KEY_ID$/, output: "accessKeyId" }],
  companions: [{ name: /^R2_(ENDPOINT|ACCOUNT_ID|BUCKET)$/, field: "accountId" }],
  minLength: 32,
  entropy: 3,
  advanced: true,
  connect: { url: "https://developers.cloudflare.com/r2/api/tokens/", label: "Create an account API token", field: "token" },
};
