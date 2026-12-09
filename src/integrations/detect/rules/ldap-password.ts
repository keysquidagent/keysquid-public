import type { DetectRule } from "../types";

export const ldapPassword: DetectRule = {
  id: "ldap-password",
  providerId: "ldap-password",
  service: { name: "LDAP", color: "#2E5C8A" },
  names: [/^LDAP_BIND_PASSWORD$/],
  companions: [{ name: /^LDAP_(BIND_DN|URL)$/, field: "bindDn" }],
  minLength: 8,
  entropy: 2.5,
  advanced: true,
  connect: { url: "https://ldap.com/the-ldap-modify-operation/", label: "Use an admin bind", field: "bindPassword" },
};
