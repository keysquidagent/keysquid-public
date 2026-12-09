import type { DetectRule } from "../types";

export const redisCredentials: DetectRule = {
  id: "redis-credentials",
  providerId: "redis-credentials",
  service: { name: "Redis", color: "#DC382D" },
  values: [/\b(rediss?:\/\/[^:\s/@]*:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^(REDIS_URL|KV_URL|REDIS_PASSWORD)$/],
  noHint: true,
  advanced: true,
  connect: { url: "https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/", label: "Use an admin connection URL", field: "adminPassword" },
};
