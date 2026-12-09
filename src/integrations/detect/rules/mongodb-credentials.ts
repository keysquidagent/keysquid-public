import type { DetectRule } from "../types";

export const mongodbCredentials: DetectRule = {
  id: "mongodb-credentials",
  providerId: "mongodb-credentials",
  service: { name: "MongoDB", color: "#47A248" },
  values: [/\b(mongodb(?:\+srv)?:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^MONGODB_PASSWORD$/],
  noHint: true,
  advanced: true,
  connect: { url: "https://www.mongodb.com/docs/manual/reference/method/db.createUser/", label: "Use an admin connection string", field: "adminPassword" },
};
