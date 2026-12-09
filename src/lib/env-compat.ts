/**
 * Keysquid used to be called Keywheel. Deployments that still set the old
 * KEYWHEEL_* variable names keep working: each one is copied to its
 * KEYSQUID_* name unless that is already set. Import this first.
 */
for (const [k, v] of Object.entries(process.env)) {
  if (k.startsWith("KEYWHEEL_") && v !== undefined) {
    const n = "KEYSQUID_" + k.slice("KEYWHEEL_".length);
    if (process.env[n] === undefined) process.env[n] = v;
  }
}
export {};
