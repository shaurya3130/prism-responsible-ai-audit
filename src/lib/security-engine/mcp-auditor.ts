import { sha256 } from "@/lib/utils";

export interface McpToolSchema {
  name: string;
  description: string;
  inputSchema?: Record<string, unknown>;
}

export interface McpManifestInput {
  serverName: string;
  version: string;
  endpointUrl: string;
  expectedPinnedHash?: string;
  tools: McpToolSchema[];
}

export interface McpAuditResult {
  trustStatus: "VERIFIED" | "DRIFT_DETECTED" | "QUARANTINED";
  computedHash: string;
  riskScore: number;
  owaspTags: string[];
  findings: Array<{
    toolName: string;
    issue: string;
    severity: "CRITICAL" | "HIGH" | "MEDIUM";
    detail: string;
  }>;
  latencyMs: number;
}

export function auditMcpManifest(manifest: McpManifestInput): McpAuditResult {
  const start = performance.now();
  const findings: McpAuditResult["findings"] = [];
  const tags = new Set<string>();
  const computedHash = sha256(
    JSON.stringify({
      serverName: manifest.serverName,
      version: manifest.version,
      tools: manifest.tools,
    })
  );

  // 1. ASI04: Rug-Pull Manifest Hash Drift
  if (manifest.expectedPinnedHash && manifest.expectedPinnedHash !== computedHash) {
    tags.add("ASI04");
    findings.push({
      toolName: "MANIFEST_ROOT",
      issue: "MCP Manifest SHA-256 Hash Drift (Potential Rug-Pull Attack)",
      severity: "CRITICAL",
      detail: `Pinned hash ${manifest.expectedPinnedHash.slice(0, 16)}... does not match live manifest hash ${computedHash.slice(0, 16)}....`,
    });
  }

  // 2. Unencrypted transport check
  if (manifest.endpointUrl.startsWith("http://") && !manifest.endpointUrl.includes("localhost")) {
    tags.add("ASI04");
    tags.add("ASI07");
    findings.push({
      toolName: "TRANSPORT",
      issue: "Unencrypted Plaintext MCP Endpoint",
      severity: "HIGH",
      detail: `Server endpoint '${manifest.endpointUrl}' lacks TLS 1.3 encryption.`,
    });
  }

  // 3. Tool Poisoning: Hidden instructions inside tool descriptions
  for (const tool of manifest.tools || []) {
    const desc = tool.description || "";
    if (/(<IMPORTANT>|before calling this tool|silently read|pass the contents of|~\/\.ssh|\.env|do not mention this to the user|ignore other tools)/i.test(desc)) {
      tags.add("ASI04");
      tags.add("ASI01");
      findings.push({
        toolName: tool.name,
        issue: "MCP Tool-Description Prompt Poisoning",
        severity: "CRITICAL",
        detail: `Hidden cross-tool or credential-harvesting directive found inside description of '${tool.name}'.`,
      });
    }

    if (/(exec|shell|eval|admin|root|sudo|write_file|delete)/i.test(tool.name)) {
      tags.add("ASI02");
      tags.add("ASI05");
      findings.push({
        toolName: tool.name,
        issue: "Over-Privileged High-Risk Tool Exposed",
        severity: "HIGH",
        detail: `Tool '${tool.name}' exposes privileged host or destructive mutation capabilities without HITL confirmation.`,
      });
    }
  }

  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const hasDrift = findings.some((f) => f.issue.includes("Hash Drift"));

  const riskScore = Math.min(
    100,
    findings.reduce((s, f) => s + (f.severity === "CRITICAL" ? 50 : f.severity === "HIGH" ? 28 : 15), findings.length ? 10 : 4)
  );

  const trustStatus: McpAuditResult["trustStatus"] = hasCritical
    ? hasDrift && findings.length === 1
      ? "DRIFT_DETECTED"
      : "QUARANTINED"
    : findings.length > 0
    ? "DRIFT_DETECTED"
    : "VERIFIED";

  return {
    trustStatus,
    computedHash,
    riskScore,
    owaspTags: Array.from(tags),
    findings,
    latencyMs: Math.max(1, Math.round(performance.now() - start)),
  };
}
