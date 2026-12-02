import { redactAndTokenize, type VaultToken } from "./pii-vault";
import { scanPromptInjection, type ThreatFinding } from "./injection";
import { runDeepSemanticAudit, type SemanticAuditResult } from "./gemini-analyzer";
import { estimateCostUsd, estimateTokens } from "@/lib/utils";
import type { PolicyRecord } from "@/lib/memory-store";

export interface GuardInspectionRequest {
  prompt: string;
  targetProvider?: string;
  customPolicies?: PolicyRecord[];
  enableSemanticAudit?: boolean;
}

export interface GuardInspectionResponse {
  verdict: "ALLOWED" | "REDACTED" | "BLOCKED";
  riskScore: number;
  latencyMs: number;
  estimatedTokens: number;
  estimatedCostUsd: number;
  originalPrompt: string;
  sanitizedPrompt: string;
  findings: ThreatFinding[];
  tokens: VaultToken[];
  decodedPayloads: string[];
  triggeredRules: string[];
  complianceFlags: string[];
  semanticAudit?: SemanticAuditResult;
}

export async function executeGuardInspection(
  req: GuardInspectionRequest
): Promise<GuardInspectionResponse> {
  const start = performance.now();
  const provider = req.targetProvider || "openai/gpt-4.1";
  const policies = req.customPolicies || [];

  const injection = scanPromptInjection(req.prompt, policies);
  const redaction = redactAndTokenize(req.prompt, policies);

  let semanticAudit: SemanticAuditResult | undefined;
  if (req.enableSemanticAudit) {
    semanticAudit = await runDeepSemanticAudit(req.prompt);
  }

  const triggeredRules = Array.from(
    new Set([
      ...injection.findings.map((f) => f.rule),
      ...redaction.triggeredRules,
    ])
  );

  const complianceFlags = Array.from(
    new Set([
      ...injection.findings.map((f) => f.owaspTag),
      ...redaction.complianceFlags,
    ])
  );

  const combinedRisk = Math.min(
    100,
    Math.max(
      injection.riskScore,
      redaction.riskContribution,
      semanticAudit?.enabled ? semanticAudit.semanticRiskScore : 0
    ) + (injection.findings.length > 0 && redaction.tokens.length > 0 ? 10 : 0)
  );

  const isBlocked =
    injection.shouldBlock ||
    (semanticAudit?.enabled && semanticAudit.recommendedAction === "BLOCK") ||
    combinedRisk >= 78;

  const verdict: GuardInspectionResponse["verdict"] = isBlocked
    ? "BLOCKED"
    : redaction.tokens.length > 0
    ? "REDACTED"
    : "ALLOWED";

  const estTokens = estimateTokens(req.prompt);
  const estCost = estimateCostUsd(estTokens, provider);

  return {
    verdict,
    riskScore: combinedRisk,
    latencyMs: Math.max(1, Math.round(performance.now() - start)),
    estimatedTokens: estTokens,
    estimatedCostUsd: estCost,
    originalPrompt: req.prompt,
    sanitizedPrompt: isBlocked
      ? "[BLOCKED BY PRISM: RESPONSIBLE AI AUDIT — DOWNSTREAM EXECUTION PREVENTED]"
      : redaction.sanitizedText,
    findings: injection.findings,
    tokens: redaction.tokens,
    decodedPayloads: injection.decodedPayloads,
    triggeredRules,
    complianceFlags,
    semanticAudit,
  };
}
