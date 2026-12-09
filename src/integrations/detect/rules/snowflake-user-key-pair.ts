import type { DetectRule } from "../types";

export const snowflake: DetectRule = {
  id: "snowflake-user-key-pair",
  providerId: "snowflake-user-key-pair",
  service: { name: "Snowflake", color: "#29B5E8" },
  names: [/^SNOWFLAKE_PRIVATE_KEY$/],
  companions: [{ name: /^SNOWFLAKE_(ACCOUNT|USER|WAREHOUSE|DATABASE|ROLE)$/, field: "account" }],
  minLength: 100,
  entropy: 4,
  advanced: true,
  connect: { url: "https://docs.snowflake.com/en/user-guide/key-pair-auth", label: "Set up key-pair auth", field: "adminPrivateKey" },
};
