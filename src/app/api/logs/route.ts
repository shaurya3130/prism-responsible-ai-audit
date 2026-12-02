import { NextResponse } from "next/server";
import { db } from "@/db";
import { auditLogs } from "@/db/schema";
import { desc } from "drizzle-orm";
import { getMemoryStore } from "@/lib/memory-store";

export async function GET(req: Request) {
  const { searchParams } = new URL(req.url);
  const verdictFilter = searchParams.get("verdict");
  const channelFilter = searchParams.get("channel");
  const q = (searchParams.get("q") || "").toLowerCase();

  let logs = getMemoryStore().logs;
  if (db) {
    const dbRows = await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(250);
    if (dbRows.length > 0) {
      logs = dbRows.map((r) => ({
        ...r,
        verdict: r.verdict as "ALLOWED" | "REDACTED" | "BLOCKED",
        createdAt: r.createdAt.toISOString(),
      }));
    }
  }

  const filtered = logs.filter((l) => {
    if (verdictFilter && verdictFilter !== "ALL" && l.verdict !== verdictFilter) return false;
    if (channelFilter && channelFilter !== "ALL" && l.sourceChannel !== channelFilter) return false;
    if (
      q &&
      !l.originalSnippet.toLowerCase().includes(q) &&
      !l.actorEmail.toLowerCase().includes(q) &&
      !l.triggeredRules.join(" ").toLowerCase().includes(q) &&
      !l.complianceFlags.join(" ").toLowerCase().includes(q)
    ) {
      return false;
    }
    return true;
  });

  const total = logs.length || 1;
  const blocked = logs.filter((l) => l.verdict === "BLOCKED").length;
  const redacted = logs.filter((l) => l.verdict === "REDACTED").length;
  const allowed = logs.filter((l) => l.verdict === "ALLOWED").length;
  const avgLatencyMs = Math.round(logs.reduce((s, l) => s + l.latencyMs, 0) / total);
  const totalTokens = logs.reduce((s, l) => s + l.estimatedTokens, 0);
  const totalCostUsd = Number(logs.reduce((s, l) => s + l.estimatedCostUsd, 0).toFixed(5));

  const owaspCounts: Record<string, number> = {};
  for (const l of logs) {
    for (const flag of l.complianceFlags) {
      owaspCounts[flag] = (owaspCounts[flag] || 0) + 1;
    }
  }

  return NextResponse.json({
    logs: filtered,
    telemetry: {
      total: logs.length,
      blocked,
      redacted,
      allowed,
      blockRatePct: Number(((blocked / total) * 100).toFixed(1)),
      avgLatencyMs,
      totalTokens,
      totalCostUsd,
      owaspCounts,
    },
  });
}
