/**
 * Coexistence with 1Password during a migration: `keysquid run` / `export`
 * resolve values that are 1Password secret references (op://vault/item/field)
 * through the 1Password CLI (`op read`), so a team can move one variable at a
 * time. Keysquid itself never sees 1Password credentials; `op` does the read
 * with the user's own 1Password session or service account token.
 */

/** op://<vault>/<item>[/<section>]/<field>[?attribute=…] (1Password's documented reference syntax). */
export const OP_REF = /^op:\/\/[^/\s]+\/[^/\s]+(?:\/[^/\s]+){1,2}(?:\?[\w=&.-]+)?$/;

export const isOpRef = (v: string) => OP_REF.test(v.trim());

export type OpReader = (ref: string) => string;

/**
 * Replace every op:// value. `read` runs `op read --no-newline <ref>`; one call
 * per distinct reference. Throws a clear error naming the variable (never a
 * value) when `op` is missing or a reference can't be read.
 */
export function resolveOpRefs(vars: { key: string; value: string }[], read: OpReader): { key: string; value: string }[] {
  const cache = new Map<string, string>();
  return vars.map((v) => {
    const ref = v.value.trim();
    if (!isOpRef(ref)) return v;
    if (!cache.has(ref)) {
      try {
        cache.set(ref, read(ref));
      } catch (e) {
        const msg = (e as { code?: string }).code === "ENOENT" ? "the 1Password CLI (op) isn't installed or isn't on PATH" : "op read failed (sign in with `op signin`, or set OP_SERVICE_ACCOUNT_TOKEN)";
        throw new Error(`${v.key} is a 1Password reference, but ${msg}.`);
      }
    }
    return { key: v.key, value: cache.get(ref)! };
  });
}
