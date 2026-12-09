import { z } from "zod";
import type { Detection } from "@/integrations/detect/types";
import type { OnboardingItem } from "@/lib/db/schema";

/**
 * The only shape an onboarding item may have: names, labels and ids. Strict,
 * so a stray `value` (or anything else) is rejected rather than stored, and
 * the hint can't carry more than four characters of a key.
 */
const label = z.string().max(80).regex(/^[^\n\r\t]*$/);
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const HINT_RE = /^…[A-Za-z0-9_-]{4}$/;

export const itemSchema = z.strictObject({
    var: z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/),
    kind: z.enum(["key", "setting", "unknown"]),
    ruleId: z.string().regex(/^[a-z0-9-]{1,60}$/).nullable(),
    providerId: z.string().regex(/^[a-z0-9-]{1,60}$/).nullable(),
    service: label.nullable(),
    icon: z.string().regex(/^[a-z0-9.-]{1,60}$/).nullable(),
    confidence: z.enum(["value", "name", "none"]),
    hint: z.string().regex(HINT_RE).nullable(),
    output: z.string().regex(/^[A-Za-z0-9_]{1,40}$/).nullable(),
    companion: z.boolean(),
    readable: z.boolean(),
    stored: z.enum(["stored", "quota", "unreadable", "failed", "reference"]),
    kvSecretId: z.string().regex(UUID).nullable(),
    autopilot: z.boolean(),
    state: z.enum(["detected", "connecting", "connected", "autopilot", "reminder", "skipped"]),
    integrationId: z.string().regex(UUID).nullable(),
    secretId: z.string().regex(UUID).nullable(),
});

export const itemsSchema = z.array(itemSchema).max(500);

/**
 * What the browser may report after a .env import (recordDetections): names,
 * labels and ids. Strict: a `value` field, a long hint or anything unknown
 * fails the whole request.
 */
export const detectionInputSchema = z.strictObject({
  var: z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/),
  kind: z.enum(["key", "setting", "unknown"]),
  ruleId: z.string().regex(/^[a-z0-9-]{1,60}$/).nullable(),
  /** Only a label one of our rules declares is kept (see sanitizeItems). */
  service: z.string().max(40).regex(/^[A-Za-z0-9 .-]*$/).nullable().optional(),
  confidence: z.enum(["value", "name", "none"]),
  hint: z.string().regex(HINT_RE).nullable(),
  output: z.string().regex(/^[A-Za-z0-9_]{1,40}$/).nullable(),
  companion: z.boolean(),
  stored: z.enum(["stored", "quota", "failed", "reference"]),
  kvSecretId: z.string().regex(UUID).nullable(),
});
export const detectionsInputSchema = z.array(detectionInputSchema).max(500);

/** What the agent's scan (or the browser's .env import) reports for one variable. */
export type ScannedVar = Detection & { readable: boolean; stored: OnboardingItem["stored"]; kvSecretId: string | null };

/** Build a fresh item from a detection. Autopilot is on by default for keys Keysquid can rotate. */
export function toItem(s: ScannedVar, rotatable: (providerId: string) => boolean): OnboardingItem {
  const canRotate = s.kind === "key" && !s.companion && !!s.providerId && rotatable(s.providerId);
  return {
    var: s.var,
    kind: s.kind,
    ruleId: s.ruleId,
    providerId: s.providerId,
    service: s.service?.name ?? null,
    icon: s.service?.icon ?? null,
    confidence: s.confidence,
    hint: s.hint && HINT_RE.test(s.hint) ? s.hint : null,
    output: s.output,
    companion: s.companion,
    readable: s.readable,
    stored: s.stored,
    kvSecretId: s.kvSecretId,
    autopilot: canRotate,
    state: "detected",
    integrationId: null,
    secretId: null,
  };
}
