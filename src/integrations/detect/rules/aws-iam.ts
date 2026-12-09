import type { DetectRule } from "../types";

export const awsIam: DetectRule = {
  id: "aws-iam",
  providerId: "aws-iam",
  service: { name: "AWS", color: "#FF9900", icon: "aws-iam" },
  values: [/\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16})\b/],
  names: [/^AWS_ACCESS_KEY_ID$/, /^AWS_SECRET_ACCESS_KEY$/],
  outputs: [{ name: /SECRET/, output: "secretAccessKey" }, { name: /ACCESS_KEY_ID$/, output: "accessKeyId" }],
  companions: [{ name: /^AWS_(DEFAULT_)?REGION$/, field: "region" }],
  minLength: 40,
  entropy: 4,
  advanced: true,
  connect: { url: "https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreateAccessKey.html", label: "Create a rotator key", field: "secretAccessKey", scopes: "A separate IAM user allowed only iam:CreateAccessKey, iam:DeleteAccessKey and iam:ListAccessKeys on your app's user." },
  scan: { id: "aws-access-key", name: "AWS access key ID" },
};
