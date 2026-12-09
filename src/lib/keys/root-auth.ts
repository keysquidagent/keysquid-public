import { makeVersionAuth, type VersionAuth } from "../../engine/version-auth";

/**
 * Version/KV tags across workspace root generations.
 * New tags and MACs use the current (newest) root; a tag made with any live
 * root still verifies, so values tagged before a rekey keep working until the
 * background re-seal re-tags them.
 */
export function multiRootVersionAuth(rootsB64u: string[], strict: boolean): VersionAuth {
  if (!rootsB64u.length) throw new Error("no workspace root secret");
  const auths = rootsB64u.map((r) => makeVersionAuth(r, strict));
  const cur = auths[auths.length - 1]!;
  return {
    strict,
    tag: cur.tag,
    kvTag: cur.kvTag,
    mac: cur.mac,
    ok: (v) => auths.some((a) => a.ok(v)),
    kvOk: (r) => auths.some((a) => a.kvOk(r)),
  };
}
