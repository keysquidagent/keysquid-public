/** One audit log entry as callers write it (src/lib/audit.ts). Kept apart so the agent can share the type. */
export type AuditInput = {
  workspaceId: string;
  // "mcp": a machine identity acting through the Keysquid MCP server (meta.identity names it).
  // "mcp:oauth:<app name>": an AI app connected with OAuth through the remote MCP endpoint (/mcp).
  actor: "user" | "worker" | "agent" | "stripe" | "system" | "mcp" | `mcp:oauth:${string}`;
  actorUserId?: string | null;
  action: string;
  targetType?: string;
  targetId?: string;
  meta?: Record<string, unknown>;
  ip?: string | null;
};
