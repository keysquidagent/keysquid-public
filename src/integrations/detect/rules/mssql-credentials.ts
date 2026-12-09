import type { DetectRule } from "../types";

export const mssqlCredentials: DetectRule = {
  id: "mssql-credentials",
  providerId: "mssql-credentials",
  service: { name: "SQL Server", color: "#CC2927" },
  names: [/^MSSQL_(CONNECTION_STRING|PASSWORD)$/],
  minLength: 8,
  entropy: 2.5,
  advanced: true,
  connect: { url: "https://learn.microsoft.com/sql/t-sql/statements/create-login-transact-sql", label: "Use an admin connection string", field: "" },
};
