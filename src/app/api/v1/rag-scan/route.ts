import { NextResponse } from "next/server";
import { z } from "zod";
import { scanRagDocument } from "@/lib/security-engine/rag-scanner";
import { getMemoryStore } from "@/lib/memory-store";
import { db } from "@/db";
import { auditLogs } from "@/db/schema";

const RagSchema = z.object({
  documentText: z.string().min(1).max(60000),
  sourceName: z.string().default("retrieved_doc.md"),
  workspaceId: z.string().default("ws_prod_core"),
});

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const parsed = RagSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json({ error: "INVALID_RAG_PAYLOAD" }, { status: 400 });
    }

    const result = scanRagDocument(parsed.data.documentText, parsed.data.sourceName);
    const store = getMemoryStore();

    const logEntry = {
      workspaceId: parsed.data.workspaceId,
      actorEmail: "rag-pipeline@prism.io",
      sessionThreadId: `rag_${Date.now().toString().slice(-5)}`,
      sourceChannel: "RAG_SCANNER",
      targetProvider: "google/gemini-2.5-pro",
      originalSnippet: `[${parsed.data.sourceName}] ${parsed.data.documentText.slice(0, 200)}`,
      sanitizedOutput: result.sanitizedDocument.slice(0, 240),
      verdict: (result.verdict === "QUARANTINED" ? "BLOCKED" : "ALLOWED") as "BLOCKED" | "ALLOWED",
      riskScore: result.riskScore,
      latencyMs: result.latencyMs,
      estimatedTokens: Math.ceil(parsed.data.documentText.length / 4),
      estimatedCostUsd: 0.00018,
      triggeredRules: result.findings.map((f) => f.type),
      complianceFlags: result.owaspTags,
      redactionCount: result.findings.length,
      metadata: { sourceName: parsed.data.sourceName },
    };

    if (db) {
      await db.insert(auditLogs).values(logEntry);
    } else {
      store.logs.unshift({ id: store.nextId++, ...logEntry, createdAt: new Date().toISOString() });
    }

    return NextResponse.json(result);
  } catch (err) {
    return NextResponse.json(
      { error: "RAG_SCAN_ERROR", message: err instanceof Error ? err.message : "Error" },
      { status: 500 }
    );
  }
}
