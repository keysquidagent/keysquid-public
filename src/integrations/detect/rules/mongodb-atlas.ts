import type { DetectRule } from "../types";

export const mongodbAtlas: DetectRule = {
  id: "mongodb-atlas",
  providerId: "mongodb-atlas",
  service: { name: "MongoDB Atlas", color: "#00684A" },
  values: [/\b(mongodb\+srv:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"/]+\.mongodb\.net[^\s'"]*)/],
  names: [/^(MONGODB_URI|MONGO_URL|MONGODB_URL)$/],
  advanced: true,
  noHint: true,
  connect: { url: "https://www.mongodb.com/docs/api/doc/atlas-admin-api-v2/", label: "Create a service account", field: "clientSecret", scopes: "Organization → Access manager → Service accounts, with Project Owner on this project." },
};
