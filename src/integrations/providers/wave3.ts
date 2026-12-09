import type { ProviderDefinition } from "../types";
import { ldapPassword } from "./wave3/ldap";
import { mongodbCredentials } from "./wave3/mongodb";
import { mssqlCredentials, mysqlCredentials, oracleCredentials } from "./wave3/sql";

export { wave3Deps } from "./wave3/drivers";

/**
 * Wave 3: database and directory providers that need a driver (mysql2, mssql,
 * mongodb, oracledb, ldapts). Drivers are imported lazily inside each call.
 */
export const wave3Providers: ProviderDefinition[] = [mysqlCredentials, mssqlCredentials, mongodbCredentials, ldapPassword, oracleCredentials];
