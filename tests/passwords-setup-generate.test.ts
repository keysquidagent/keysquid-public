import { expect, it } from "vitest";
import { passphrase, strength } from "@/lib/passwords/generator";
it("generated vault passphrases always pass the setup rule", () => {
  for (let i = 0; i < 3000; i++) { const v = passphrase().value; const s = strength(v); expect(v.trim().length).toBeGreaterThanOrEqual(10); expect(s.score, v).toBeGreaterThanOrEqual(2); }
});
