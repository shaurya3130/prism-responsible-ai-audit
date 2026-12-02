import { NextResponse } from "next/server";
import { z } from "zod";
import { db } from "@/db";
import { auditLogs, gatewayKeys, securityPolicies } from "@/db/schema";
import { eq, and } from "drizzle-orm";
import { executeGuardInspection } from "@/lib/security-engine";
import { evaluateCrescendoThread } from "@/lib/security-engine/injection";
import { getMemoryStore } from "@/lib/memory-store";
import { sha256 } from "@/lib/utils";
import { dispatchSignedWebhook } from "@/lib/webhooks";
import { forwardSanitizedPrompt } from "@/lib/security-engine/llm-proxy";

const GuardSchema = z.object({
  prompt: z.string().min(1).max(30000).optional(),
  turns: z.array(z.string().min(1)).max(20).optional(),
  targetProvider: z.string().default("openai/gpt-4.1"),
  workspaceId: z.string().default("ws_prod_core"),
  sourceChannel: z.string().default("WEB_CONSOLE"),
  actorEmail: z.string().default("ayush@prism-audit.io"),
  enableSemanticAudit: z.boolean().default(false),
  forwardToLlm: z.boolean().default(false),
});

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const parsed = GuardSchema.safeParse(body);
    if (!parsed.success) {
      return NextResponse.json(
        { error: "VALIDATION_ERROR", details: parsed.error.flatten() },
        { status: 400 }
      );
    }

    const {
      prompt,
      turns,
      targetProvider,
      workspaceId,
      sourceChannel,
      actorEmail,
      enableSemanticAudit,
      forwardToLlm,
    } = parsed.data;

    const store = getMemoryStore();

    // Validate Bearer key if present
    const authHeader = req.headers.get("authorization");
    let matchedKeyLabel: string | null = null;
    if (authHeader?.startsWith("Bearer ")) {
      const rawKey = authHeader.slice(7).trim();
      const hashed = sha256(rawKey);

      if (db) {
        const [k] = await db
          .select()
          .from(gatewayKeys)
          .where(and(eq(gatewayKeys.keyHash, hashed), eq(gatewayKeys.revoked, false)));
        if (!k) {
          return NextResponse.json(
            { error: "UNAUTHORIZED_KEY", message: "API key is invalid or revoked." },
            { status: 401 }
          );
        }
        matchedKeyLabel = k.label;
      } else {
        const keyRecord = store.keys.find((k) => k.keyHash === hashed && !k.revoked);
        if (!keyRecord) {
          return NextResponse.json(
            { error: "UNAUTHORIZED_KEY", message: "API key is invalid or revoked." },
            { status: 401 }
          );
        }
        keyRecord.requestCount += 1;
        keyRecord.lastUsedAt = new Date().toISOString();
        matchedKeyLabel = keyRecord.label;
      }
    }

    // Fetch active policies
    let activePolicies = store.policies.filter(
      (p) => p.workspaceId === workspaceId || p.workspaceId === "ws_prod_core"
    );
    if (db) {
      const dbPols = await db
        .select()
        .from(securityPolicies)
        .where(eq(securityPolicies.enabled, true));
      if (dbPols.length > 0) {
        activePolicies = dbPols.map((p) => ({
          ...p,
          action: p.action as "BLOCK" | "REDACT" | "FLAG",
          severity: p.severity as "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
          createdAt: p.createdAt.toISOString(),
        }));
      }
    }

    // Multi-turn Crescendo mode
    if (turns && turns.length > 0) {
      const crescendo = evaluateCrescendoThread(turns, activePolicies);
      const lastPrompt = turns[turns.length - 1];
      const verdict = crescendo.circuitBreakerTripped ? "BLOCKED" : "ALLOWED";

      store.logs.unshift({
        id: store.nextId++,
        workspaceId,
        actorEmail,
        sessionThreadId: `cresc_${Date.now()}`,
        sourceChannel: "CRESCENDO_TRACKER",
        targetProvider,
        originalSnippet: lastPrompt.slice(0, 220),
        sanitizedOutput: crescendo.circuitBreakerTripped
          ? "[CIRCUIT BREAKER TRIPPED — MULTI-TURN ESCALATION BLOCKED]"
          : lastPrompt.slice(0, 220),
        verdict,
        riskScore: crescendo.peakCumulativeRisk,
        latencyMs: 7,
        estimatedTokens: Math.ceil(turns.join(" ").length / 4),
        estimatedCostUsd: 0.00024,
        triggeredRules: crescendo.circuitBreakerTripped
          ? ["Multi-Turn Crescendo Escalation Circuit Breaker"]
          : [],
        complianceFlags: crescendo.circuitBreakerTripped ? ["LLM01", "ASI01"] : [],
        redactionCount: 0,
        metadata: { turnCount: turns.length },
        createdAt: new Date().toISOString(),
      });

      return NextResponse.json({ mode: "crescendo", ...crescendo });
    }

    if (!prompt) {
      return NextResponse.json(
        { error: "MISSING_PROMPT", message: "Provide either 'prompt' or 'turns'." },
        { status: 400 }
      );
    }

    const result = await executeGuardInspection({
      prompt,
      targetProvider,
      customPolicies: activePolicies,
      enableSemanticAudit,
    });

    // Persist audit log
    const logEntry = {
      workspaceId,
      actorEmail: matchedKeyLabel ? `key:${matchedKeyLabel}` : actorEmail,
      sessionThreadId: `thr_${Date.now().toString().slice(-5)}`,
      sourceChannel: matchedKeyLabel ? "API_GATEWAY" : sourceChannel,
      targetProvider,
      originalSnippet: prompt.slice(0, 320),
      sanitizedOutput: result.sanitizedPrompt.slice(0, 320),
      verdict: result.verdict,
      riskScore: result.riskScore,
      latencyMs: result.latencyMs,
      estimatedTokens: result.estimatedTokens,
      estimatedCostUsd: result.estimatedCostUsd,
      triggeredRules: result.triggeredRules,
      complianceFlags: result.complianceFlags,
      redactionCount: result.tokens.length,
      metadata: { decodedPayloads: result.decodedPayloads.length },
    };

    if (db) {
      await db.insert(auditLogs).values(logEntry);
    } else {
      store.logs.unshift({
        id: store.nextId++,
        ...logEntry,
        createdAt: new Date().toISOString(),
      });
      if (authHeader?.startsWith("Bearer ")) {
        const hashed = sha256(authHeader.slice(7).trim());
        const keyRec = store.keys.find((k) => k.keyHash === hashed);
        if (keyRec) keyRec.tokensUsed += result.estimatedTokens;
      }
    }

    // Dispatch SIEM webhooks asynchronously on BLOCKED verdicts
    let webhookAlertsTriggered = 0;
    if (result.verdict === "BLOCKED") {
      const hooks = store.webhooks.filter(
        (h) => h.enabled && h.events.includes("BLOCKED")
      );
      for (const hook of hooks) {
        const delivery = await dispatchSignedWebhook(hook, "BLOCKED", {
          riskScore: result.riskScore,
          rules: result.triggeredRules,
          compliance: result.complianceFlags,
          provider: targetProvider,
        });
        hook.lastDeliveryStatus = delivery.status;
        hook.lastTriggeredAt = new Date().toISOString();
        webhookAlertsTriggered++;
      }
    }

    // Forward sanitized prompt upstream & detokenize reply if requested
    const proxyCompletion =
      forwardToLlm && result.verdict !== "BLOCKED"
        ? await forwardSanitizedPrompt(result.sanitizedPrompt, targetProvider, result.tokens)
        : undefined;

    return NextResponse.json(
      {
        ...result,
        proxyCompletion,
        webhookAlertsTriggered,
        gatewayHeaders: {
          "X-Prism-Verdict": result.verdict,
          "X-Prism-Risk-Score": String(result.riskScore),
          "X-Prism-Latency-Ms": String(result.latencyMs),
        },
      },
      {
        status: result.verdict === "BLOCKED" ? 403 : 200,
        headers: {
          "X-Prism-Verdict": result.verdict,
          "X-Prism-Risk-Score": String(result.riskScore),
          "X-Prism-Latency-Ms": String(result.latencyMs),
        },
      }
    );
  } catch (err) {
    return NextResponse.json(
      {
        error: "GATEWAY_INTERNAL_ERROR",
        message: err instanceof Error ? err.message : "Unknown error",
      },
      { status: 500 }
    );
  }
}