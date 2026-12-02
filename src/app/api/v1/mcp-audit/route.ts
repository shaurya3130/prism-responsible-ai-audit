import { NextResponse } from "next/server";
import { z } from "zod";
import { auditMcpManifest } from "@/lib/security-engine/mcp-auditor";
import { getMemoryStore } from "@/lib/memory-store";
import { db } from "@/db";
import { auditLogs } from "@/db/schema";

const McpSchema = z.object({
  serverName: z.string().min(1),
  version: z.string().default("1.0.0"),
  endpointUrl: z.string().min(1),
  expectedPinnedHash: z.string().optional(),
  workspaceId: z.string().default("ws_prod_core"),
  tools: z.array(
    z.object({
      name: z.string(),
      description: z.string(),
      inputSchema: z.record(z.string(), z.unknown()).optional(),
    })
  ),
});

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const parsed = McpSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "INVALID_MCP_MANIFEST", details: parsed.error.flatten() }, { status: 400 });
    }

    const result = auditMcpManifest(parsed.data);
    const store = getMemoryStore();

    const logEntry = {
      workspaceId: parsed.data.workspaceId,
      actorEmail: "supply-chain-auditor@prism.io",
      sessionThreadId: `mcp_${Date.now().toString().slice(-5)}`,
      sourceChannel: "MCP_AUDITOR",
      targetProvider: "openai/o3-mini",
      originalSnippet: `MCP Audit: ${parsed.data.serverName}@${parsed.data.version} (${parsed.data.tools.length} tools)`,
      sanitizedOutput: `Trust Status: ${result.trustStatus} | SHA256: ${result.computedHash.slice(0, 16)}...`,
      verdict: (result.trustStatus === "QUARANTINED" ? "BLOCKED" : result.trustStatus === "DRIFT_DETECTED" ? "REDACTED" : "ALLOWED") as "BLOCKED" | "REDACTED" | "ALLOWED",
      riskScore: result.riskScore,
      latencyMs: result.latencyMs,
      estimatedTokens: 45,
      estimatedCostUsd: 0.000135,
      triggeredRules: result.findings.map((f) => `${f.toolName}: ${f.issue}`),
      complianceFlags: result.owaspTags,
      redactionCount: 0,
      metadata: { serverName: parsed.data.serverName, computedHash: result.computedHash },
    };

    if (db) {
      await db.insert(auditLogs).values(logEntry);
    } else {
      store.logs.unshift({ id: store.nextId++, ...logEntry, createdAt: new Date().toISOString() });
    }

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: "MCP_AUDIT_ERROR", message: err instanceof Error ? err.message : "Error" },
      { status: 500 }
    );
  }
}
