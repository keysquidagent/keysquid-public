import { awsEngines } from "./engines/aws";
import { httpDbEngines } from "./engines/http-db";
import { identityEngines } from "./engines/identity";
import { nosqlEngines } from "./engines/nosql";
import { sqlEngines } from "./engines/sql";
import type { DynamicEngine, SkippedDynamicEngine } from "./types";

export type { DynamicEngine, DynamicField, Lease, LeaseCtx, SkippedDynamicEngine } from "./types";
export { dynamicDeps, resetDynamicDeps } from "./deps";
export { DynamicError } from "./util";

export const dynamicEngines: DynamicEngine[] = [...sqlEngines, ...nosqlEngines, ...httpDbEngines, ...awsEngines, ...identityEngines];

const byId = new Map(dynamicEngines.map((e) => [e.id, e]));
if (byId.size !== dynamicEngines.length) throw new Error("Duplicate dynamic engine id");

export function getDynamicEngine(id: string): DynamicEngine | undefined {
  return byId.get(id);
}

/** Engines Infisical offers that Keysquid doesn't (yet), with the reason shown in the UI. */
export const skippedDynamicEngines: SkippedDynamicEngine[] = [
  { id: "cassandra", name: "Apache Cassandra", reason: "No Cassandra driver (cassandra-driver) is installed." },
  { id: "kafka", name: "Apache Kafka", reason: "No Kafka admin client (kafkajs) is installed; SASL/SCRAM user management needs one." },
  { id: "vertica", name: "Vertica", reason: "No Vertica driver is installed." },
  { id: "sap-hana", name: "SAP HANA", reason: "No SAP HANA driver (@sap/hana-client) is installed." },
  { id: "sap-ase", name: "SAP ASE", reason: "No SAP ASE/Sybase driver is installed." },
  {
    id: "ibm-api-connect",
    name: "IBM API Connect",
    reason: "No stable public API for issuing expiring app credentials: the v10 platform API differs per deployment and credentials have no native expiry.",
  },
];
