import { envMatches, pathMatches } from "./paths";

/** Shared by the browser (values), the server (keys) and the agent (values written by identities). */
export type ValidationRule = { env: string; path: string; keyPattern?: string | null; valuePattern?: string | null; minLength?: number | null; maxLength?: number | null; description?: string | null };

export function rulesFor(rules: ValidationRule[], env: string, path: string) {
  return rules.filter((r) => envMatches(r.env, env) && pathMatches(r.path, path));
}

function re(pattern: string): RegExp | null {
  try {
    // Anchored, no flags: a rule describes the whole key or value.
    return new RegExp(`^(?:${pattern})$`);
  } catch {
    return null;
  }
}

export function checkKey(rules: ValidationRule[], key: string): string | null {
  for (const r of rules) if (r.keyPattern && !re(r.keyPattern)?.test(key)) return `Key ${key} doesn't match the folder rule ${r.keyPattern}${r.description ? ` (${r.description})` : ""}.`;
  return null;
}

export function checkValue(rules: ValidationRule[], key: string, value: string): string | null {
  for (const r of rules) {
    if (r.minLength != null && value.length < r.minLength) return `${key} must be at least ${r.minLength} characters${r.description ? ` (${r.description})` : ""}.`;
    if (r.maxLength != null && value.length > r.maxLength) return `${key} must be at most ${r.maxLength} characters.`;
    if (r.valuePattern && value.length <= 10_000 && !re(r.valuePattern)?.test(value)) return `${key}'s value doesn't match the folder rule${r.description ? ` (${r.description})` : ""}.`;
  }
  return null;
}

export function validPattern(p: string): boolean {
  return p.length <= 500 && re(p) !== null;
}
