import type { DetectRule } from "../types";

export const oracledbCredentials: DetectRule = {
  id: "oracledb-credentials",
  providerId: "oracledb-credentials",
  service: { name: "Oracle Database", color: "#C74634" },
  names: [/^ORACLE_PASSWORD$/],
  minLength: 8,
  entropy: 2.5,
  advanced: true,
  connect: { url: "https://docs.oracle.com/en/database/oracle/oracle-database/19/sqlrf/ALTER-USER.html", label: "Use an admin login", field: "" },
};
