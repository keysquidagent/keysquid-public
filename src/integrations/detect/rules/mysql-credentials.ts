import type { DetectRule } from "../types";

export const mysqlCredentials: DetectRule = {
  id: "mysql-credentials",
  providerId: "mysql-credentials",
  service: { name: "MySQL", color: "#00758F" },
  values: [/\b(mysql:\/\/[^:\s/@]+:[^@\s]{6,}@[^\s'"]+)/],
  names: [/^(MYSQL_URL|MYSQL_PASSWORD)$/],
  noHint: true,
  advanced: true,
  connect: { url: "https://dev.mysql.com/doc/refman/8.0/en/create-user.html", label: "Use an admin connection string", field: "" },
};
