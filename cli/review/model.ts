/**
 * Model clients for the reviewer, on the customer's own API keys (ANTHROPIC_API_KEY / OPENAI_API_KEY). Plain fetch,
 * no SDKs, so the CLI stays one small file. Both speak the same tiny interface: a system prompt, a running
 * conversation, a set of tools, and one turn back (text and/or tool calls).
 */

export type ToolSpec = { name: string; description: string; parameters: Record<string, unknown> };
export type ToolCall = { id: string; name: string; input: Record<string, unknown> };
export type Turn = { text: string; toolCalls: ToolCall[]; usage: { input: number; output: number; cached: number }; raw?: unknown };

/** Provider-neutral conversation: the agent appends to it, the client translates. */
export type Msg =
  | { role: "user"; text: string; prefix?: string }
  | { role: "assistant"; text: string; toolCalls: ToolCall[]; raw?: unknown }
  | { role: "tool"; results: { id: string; output: string }[] };

export interface ModelClient {
  readonly provider: "anthropic" | "openai";
  readonly model: string;
  turn(req: { system: string; messages: Msg[]; tools?: ToolSpec[]; maxTokens?: number }): Promise<Turn>;
}

export class ModelError extends Error {
  constructor(message: string, readonly status?: number) { super(message); }
}

type FetchLike = typeof fetch;

/** Retries 429/5xx and network errors with backoff; anything else fails at once with the provider's message. */
async function post(f: FetchLike, url: string, headers: Record<string, string>, body: unknown, label: string): Promise<unknown> {
  let wait = 2000;
  for (let attempt = 0; ; attempt++) {
    let res: Response;
    try {
      res = await f(url, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify(body), signal: AbortSignal.timeout(180_000) });
    } catch (e) {
      if (attempt >= 4) throw new ModelError(`${label}: ${(e as Error).message}`);
      await sleep(wait); wait *= 2; continue;
    }
    const text = await res.text();
    if (res.ok) {
      try { return JSON.parse(text); } catch { throw new ModelError(`${label}: unreadable response`); }
    }
    if ((res.status === 429 || res.status >= 500) && attempt < 5) {
      const ra = Number(res.headers.get("retry-after"));
      await sleep(Number.isFinite(ra) && ra > 0 ? Math.min(ra * 1000, 60_000) : wait); wait = Math.min(wait * 2, 60_000);
      continue;
    }
    let msg = text.slice(0, 300);
    try { const j = JSON.parse(text) as { error?: { message?: string } }; msg = j.error?.message ?? msg; } catch { /* plain text */ }
    throw new ModelError(`${label} ${res.status}: ${msg}`, res.status);
  }
}
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export class AnthropicClient implements ModelClient {
  readonly provider = "anthropic" as const;
  constructor(readonly model: string, private key: string, private f: FetchLike = fetch, private base = process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com") {}
  async turn(req: { system: string; messages: Msg[]; tools?: ToolSpec[]; maxTokens?: number }): Promise<Turn> {
    const messages: unknown[] = [];
    for (const m of req.messages) {
      if (m.role === "user") messages.push({ role: "user", content: m.prefix ? [{ type: "text", text: m.prefix, cache_control: { type: "ephemeral" } }, { type: "text", text: m.text }] : [{ type: "text", text: m.text }] });
      else if (m.role === "assistant") {
        const content: unknown[] = [];
        if (m.text) content.push({ type: "text", text: m.text });
        for (const c of m.toolCalls) content.push({ type: "tool_use", id: c.id, name: c.name, input: c.input });
        messages.push({ role: "assistant", content: content.length ? content : [{ type: "text", text: "(no text)" }] });
      } else messages.push({ role: "user", content: m.results.map((r) => ({ type: "tool_result", tool_use_id: r.id, content: r.output })) });
    }
    // The system prompt and the shared pull-request context (the first user message's prefix) are cached, so every
    // agent of one review pays for them in full only once.
    const body: Record<string, unknown> = {
      model: this.model,
      max_tokens: req.maxTokens ?? 4096,
      system: [{ type: "text", text: req.system, cache_control: { type: "ephemeral" } }],
      messages,
    };
    if (req.tools?.length) body.tools = req.tools.map((t) => ({ name: t.name, description: t.description, input_schema: t.parameters }));
    const j = await post(this.f, `${this.base.replace(/\/$/, "")}/v1/messages`, { "x-api-key": this.key, "anthropic-version": "2023-06-01" }, body, `Anthropic (${this.model})`) as {
      content?: ({ type: "text"; text: string } | { type: "tool_use"; id: string; name: string; input: Record<string, unknown> })[];
      usage?: { input_tokens?: number; output_tokens?: number; cache_read_input_tokens?: number; cache_creation_input_tokens?: number };
    };
    const text = (j.content ?? []).filter((c): c is { type: "text"; text: string } => c.type === "text").map((c) => c.text).join("\n");
    const toolCalls = (j.content ?? []).filter((c): c is { type: "tool_use"; id: string; name: string; input: Record<string, unknown> } => c.type === "tool_use").map((c) => ({ id: c.id, name: c.name, input: c.input ?? {} }));
    const u = j.usage ?? {};
    return { text, toolCalls, usage: { input: (u.input_tokens ?? 0) + (u.cache_creation_input_tokens ?? 0) + (u.cache_read_input_tokens ?? 0), output: u.output_tokens ?? 0, cached: u.cache_read_input_tokens ?? 0 } };
  }
}

/** OpenAI's Responses API (tool calling on current GPT models needs it). Stateless: the full input goes each turn. */
export class OpenAIClient implements ModelClient {
  readonly provider = "openai" as const;
  constructor(readonly model: string, private key: string, private f: FetchLike = fetch, private base = process.env.OPENAI_BASE_URL ?? "https://api.openai.com") {}
  async turn(req: { system: string; messages: Msg[]; tools?: ToolSpec[]; maxTokens?: number }): Promise<Turn> {
    const input: unknown[] = [];
    for (const m of req.messages) {
      if (m.role === "user") input.push({ role: "user", content: [{ type: "input_text", text: m.prefix ? `${m.prefix}\n\n${m.text}` : m.text }] });
      else if (m.role === "assistant") {
        if (Array.isArray(m.raw)) input.push(...(m.raw as unknown[]));
        else {
          if (m.text) input.push({ role: "assistant", content: [{ type: "output_text", text: m.text }] });
          for (const c of m.toolCalls) input.push({ type: "function_call", call_id: c.id, name: c.name, arguments: JSON.stringify(c.input) });
        }
      } else for (const r of m.results) input.push({ type: "function_call_output", call_id: r.id, output: r.output });
    }
    const body: Record<string, unknown> = { model: this.model, instructions: req.system, input, max_output_tokens: req.maxTokens ?? 4096, store: false };
    if (req.tools?.length) body.tools = req.tools.map((t) => ({ type: "function", name: t.name, description: t.description, parameters: t.parameters }));
    const j = await post(this.f, `${this.base.replace(/\/$/, "")}/v1/responses`, { authorization: `Bearer ${this.key}` }, body, `OpenAI (${this.model})`) as {
      output?: ({ type: "message"; content?: { type: string; text?: string }[] } | { type: "function_call"; call_id: string; name: string; arguments: string } | { type: string })[];
      usage?: { input_tokens?: number; output_tokens?: number; input_tokens_details?: { cached_tokens?: number } };
    };
    const out = j.output ?? [];
    let text = "";
    const toolCalls: ToolCall[] = [];
    for (const o of out) {
      if (o.type === "message") text += ((o as { content?: { type: string; text?: string }[] }).content ?? []).filter((c) => c.type === "output_text").map((c) => c.text ?? "").join("");
      else if (o.type === "function_call") {
        const fc = o as { call_id: string; name: string; arguments: string };
        let args: Record<string, unknown> = {};
        try { args = JSON.parse(fc.arguments || "{}") as Record<string, unknown>; } catch { args = {}; }
        toolCalls.push({ id: fc.call_id, name: fc.name, input: args });
      }
    }
    const u = j.usage ?? {};
    // Keep the raw output items so reasoning items travel back with their function calls on the next turn.
    return { text, toolCalls, usage: { input: u.input_tokens ?? 0, output: u.output_tokens ?? 0, cached: u.input_tokens_details?.cached_tokens ?? 0 }, raw: out };
  }
}

export const DEFAULT_MODELS = {
  anthropic: { main: "claude-sonnet-5-5", fast: "claude-haiku-5-5" },
  openai: { main: "gpt-6.2-sol", fast: "gpt-6.2-sol" },
} as const;

export type Models = { main: ModelClient; fast: ModelClient; verify: ModelClient; mixed: boolean };

/**
 * Pick the models from the keys that are set. With both keys the verifier comes from the other family than the main
 * reviewer: models are worse at catching their own kind of mistakes.
 */
export function modelsFromEnv(env: Record<string, string | undefined>, opts: { model?: string; provider?: string } = {}, f: FetchLike = fetch): Models {
  const ak = env.ANTHROPIC_API_KEY?.trim(), ok = env.OPENAI_API_KEY?.trim();
  if (!ak && !ok) throw new ModelError("Set ANTHROPIC_API_KEY or OPENAI_API_KEY (your own key; Keysquid never sees your code).");
  const want = (opts.provider ?? env.KEYSQUID_REVIEW_PROVIDER ?? "").toLowerCase();
  const primary: "anthropic" | "openai" = want === "openai" && ok ? "openai" : want === "anthropic" && ak ? "anthropic" : ak ? "anthropic" : "openai";
  const mk = (p: "anthropic" | "openai", m: string) => (p === "anthropic" ? new AnthropicClient(m, ak!, f) : new OpenAIClient(m, ok!, f));
  const mainName = opts.model ?? env.KEYSQUID_REVIEW_MODEL ?? DEFAULT_MODELS[primary].main;
  const fastName = env.KEYSQUID_REVIEW_FAST_MODEL ?? DEFAULT_MODELS[primary].fast;
  const other: "anthropic" | "openai" = primary === "anthropic" ? "openai" : "anthropic";
  const hasOther = other === "anthropic" ? !!ak : !!ok;
  const verifyName = env.KEYSQUID_REVIEW_VERIFY_MODEL ?? (hasOther ? DEFAULT_MODELS[other].main : mainName);
  return { main: mk(primary, mainName), fast: mk(primary, fastName), verify: mk(hasOther ? other : primary, verifyName), mixed: hasOther };
}
