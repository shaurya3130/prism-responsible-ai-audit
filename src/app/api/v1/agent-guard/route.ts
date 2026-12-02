import { NextResponse } from "next/server";
import { z } from "zod";
import { inspectAgentToolCall } from "@/lib/security-engine/agent-firewall";
import { getMemoryStore } from "@/lib/memory-store";
import { db } from "@/db";
import { auditLogs } from "@/db/schema";

const AgentSchema = z.object({
  agentId: z.string().default("agent-autonomous-01"),
  agentRole: z.enum(["READ_ONLY_ANALYST", "SUPPORT_AGENT", "DEVOPS_COPILOT", "FINANCE_BOT"]).default("DEVOPS_COPILOT"),
  toolName: z.string().min(1),
  argumentsJson: z.record(z.string(), z.unknown()).default({}),
  allowlist: z.array(z.string()).optional(),
  callDepth: z.number().int().min(1).max(30).default(1),
  workspaceId: z.string().default("ws_prod_core"),
});

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const parsed = AgentSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "INVALID_AGENT_PAYLOAD", details: parsed.error.flatten() }, { status: 400 });
    }

    const result = inspectAgentToolCall(parsed.data);
    const store = getMemoryStore();

    const logEntry = {
      workspaceId: parsed.data.workspaceId,
      actorEmail: `${parsed.data.agentId}@agents.prism.io`,
      sessionThreadId: `agt_${Date.now().toString().slice(-5)}`,
      sourceChannel: "AGENT_FIREWALL",
      targetProvider: "anthropic/claude-sonnet-4",
      originalSnippet: `tool=${parsed.data.toolName} args=${JSON.stringify(parsed.data.argumentsJson).slice(0, 180)}`,
      sanitizedOutput:
        result.verdict === "BLOCKED"
          ? `[BLOCKED BY AGENTIC FIREWALL — ${result.owaspAgenticTags.join("/")}]`
          : `PERMITTED tool=${parsed.data.toolName}`,
      verdict: (result.verdict === "BLOCKED" ? "BLOCKED" : result.verdict === "REQUIRES_HITL" ? "REDACTED" : "ALLOWED") as "BLOCKED" | "REDACTED" | "ALLOWED",
      riskScore: result.riskScore,
      latencyMs: result.latencyMs,
      estimatedTokens: 32,
      estimatedCostUsd: 0.00019,
      triggeredRules: result.violations.map((v) => `${v.code}: ${v.title}`),
      complianceFlags: result.owaspAgenticTags,
      redactionCount: 0,
      metadata: { agentRole: parsed.data.agentRole, toolName: parsed.data.toolName },
    };

    if (db) {
      await db.insert(auditLogs).values(logEntry);
    } else {
      store.logs.unshift({ id: store.nextId++, ...logEntry, createdAt: new Date().toISOString() });
    }

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: "AGENT_FIREWALL_ERROR", message: err instanceof Error ? err.message : "Error" },
      { status: 500 }
    );
  }
}
