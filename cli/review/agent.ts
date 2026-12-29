/** One review agent: a model with the repo tools, working until it submits its answer through a `submit` tool. */
import type { ModelClient, Msg, ToolSpec } from "./model";
import { runTool, type RepoCtx } from "./tools";

export type Usage = { input: number; output: number; cached: number; calls: number };
export const newUsage = (): Usage => ({ input: 0, output: 0, cached: 0, calls: 0 });

export type Budget = { maxTokens: number; used: Usage };
export const overBudget = (b: Budget) => b.used.input + b.used.output * 4 > b.maxTokens;

export type AgentResult<T> = { value: T | null; turns: number; error?: string };

/**
 * Runs the loop. `submit` is the agent's last tool: its input, checked by `accept`, is the result. A model that
 * answers in plain text instead gets one nudge; one that runs out of turns is asked to submit what it has.
 */
export async function runAgent<T>(opts: {
  client: ModelClient;
  system: string;
  user: string;
  /** Shared context put before `user`, identical across agents so the provider can cache it. */
  prefix?: string;
  ctx: RepoCtx;
  submit: ToolSpec;
  accept: (input: Record<string, unknown>) => T | null;
  maxTurns: number;
  budget: Budget;
  useRepoTools?: boolean;
  tools?: ToolSpec[];
  maxTokens?: number;
}): Promise<AgentResult<T>> {
  const tools = [...(opts.useRepoTools === false ? [] : opts.tools ?? []), opts.submit];
  const messages: Msg[] = [{ role: "user", text: opts.user, prefix: opts.prefix }];
  let nudged = false;
  for (let turn = 1; turn <= opts.maxTurns + 1; turn++) {
    if (overBudget(opts.budget)) return { value: null, turns: turn - 1, error: "token budget reached" };
    const last = turn > opts.maxTurns;
    if (last) messages.push({ role: "user", text: `You are out of steps. Call ${opts.submit.name} now with what you have established; leave out anything you could not confirm.` });
    let t;
    try {
      t = await opts.client.turn({ system: opts.system, messages, tools: last ? [opts.submit] : tools, maxTokens: opts.maxTokens ?? 4096 });
    } catch (e) {
      return { value: null, turns: turn, error: (e as Error).message };
    }
    opts.budget.used.input += t.usage.input;
    opts.budget.used.output += t.usage.output;
    opts.budget.used.cached += t.usage.cached;
    opts.budget.used.calls += 1;
    messages.push({ role: "assistant", text: t.text, toolCalls: t.toolCalls, raw: t.raw });

    const sub = t.toolCalls.find((c) => c.name === opts.submit.name);
    if (sub) {
      const v = opts.accept(sub.input);
      if (v !== null) return { value: v, turns: turn };
      if (last) return { value: null, turns: turn, error: "submitted an unusable answer" };
      messages.push({ role: "tool", results: t.toolCalls.map((c) => ({ id: c.id, output: c.id === sub.id ? `That answer doesn't match the ${opts.submit.name} format. Call it again with the required fields.` : "Skipped." })) });
      continue;
    }
    if (!t.toolCalls.length) {
      // Plain text: try to read a JSON answer out of it before nudging.
      const parsed = extractJson(t.text);
      if (parsed) { const v = opts.accept(parsed); if (v !== null) return { value: v, turns: turn }; }
      if (last || nudged) return { value: null, turns: turn, error: "no answer submitted" };
      nudged = true;
      messages.push({ role: "user", text: `Use the tools to check the code, then call ${opts.submit.name} with your answer.` });
      continue;
    }
    const results = t.toolCalls.map((c) => ({ id: c.id, output: runTool(opts.ctx, c.name, c.input ?? {}) }));
    messages.push({ role: "tool", results });
  }
  return { value: null, turns: opts.maxTurns, error: "no answer submitted" };
}

/** The first JSON object in a text (a fenced block or a bare object), or null. */
export function extractJson(text: string): Record<string, unknown> | null {
  if (!text) return null;
  const fence = /```(?:json)?\s*([\s\S]*?)```/.exec(text);
  const candidates = [fence?.[1], text.slice(text.indexOf("{"), text.lastIndexOf("}") + 1)].filter((x): x is string => !!x && x.trim().startsWith("{"));
  for (const c of candidates) {
    try { const v = JSON.parse(c) as unknown; if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>; } catch { /* next */ }
  }
  return null;
}

/** Run async jobs with at most `limit` at a time, keeping their order. */
export async function pool<T, R>(items: T[], limit: number, fn: (item: T, i: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (next < items.length) {
      const i = next++;
      out[i] = await fn(items[i]!, i);
    }
  });
  await Promise.all(workers);
  return out;
}
