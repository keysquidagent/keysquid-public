/**
 * Minimal, logic-free templates for managed Secret values:
 *   "postgres://{{ DB_USER }}:{{ DB_PASS }}@db:5432/app"
 * `{{ KEY }}`, `{{ .KEY }}` and `{{ .KEY.Value }}` (Infisical-style) are accepted. Unknown keys are an error, so a
 * typo never silently renders an empty credential.
 */
const PLACEHOLDER = /\{\{\s*\.?([A-Za-z_][A-Za-z0-9_.-]*?)(?:\.Value)?\s*\}\}/g;

export function render(tpl: string, values: Map<string, string>): string {
  const missing: string[] = [];
  const out = tpl.replace(PLACEHOLDER, (_m, key: string) => {
    const v = values.get(key);
    if (v === undefined) {
      missing.push(key);
      return "";
    }
    return v;
  });
  if (missing.length) throw new TemplateError(`template references unknown secret(s): ${[...new Set(missing)].join(", ")}`);
  return out;
}

export class TemplateError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TemplateError";
  }
}
